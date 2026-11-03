/**
 * Gossip core — runs entirely inside the Worker. All `openpgp` encrypt/decrypt
 * happens here so the main thread never blocks (root cause of the multi-second
 * freeze in SilentPassUI `services/chat.ts` L945-955 inbound decrypt).
 *
 * Ported from SilentPassUI `services/chat.ts`:
 *  - `startGossip` (SSE connect/reconnect, entry health, single in-flight read)
 *  - inbound decrypt → emit host-ready line
 *  - `sendMessage` (encrypt → POST to entry A ≠ B)
 *  - `wallet_online_query` presence (encrypt to mailbox B route key, POST via C ≠ B)
 *
 * Routing rules preserved (repo `conet-p2p-mailbox-routing-protocol`,
 * `beamio-conet-chat-protocol`, `src/docs/gitbook/l0/si-developer-guide.md`):
 * listen encrypted to mailbox B route key via entry C ≠ B with `mailbox_listen`;
 * business payload encrypted to recipient EOA user PGP via entry A ≠ B; ACK
 * encrypted to mailbox B route key. Each POST wraps inner armor to **that entry's**
 * route public key. Clients never set `X-CoNET-Hop-Sigs`.
 */

import {
	createMessage,
	decrypt,
	decryptKey,
	encrypt,
	enums,
	readKey,
	readMessage,
	readPrivateKey,
	type PrivateKey,
} from 'openpgp'
import { ethers } from 'ethers'

import type { ChatRoute, NodeInfo, PresenceEvent, StatusEvent } from '../types.js'
import type { WorkerInitPayload } from '../protocol.js'
import {
	getRandomNode,
	getRandomNodes,
	markGossipNodeBad,
	markGossipNodeHealthy,
	pickGossipEntryNodesForSend,
	pickHealthyGossipNodes,
	pickRouteNodesByArmoredKey,
	postUrl,
	postWithTimeout,
} from '../nodes.js'
import { createMailboxStreamKey, isSealedMailboxFrame, openMailboxStreamFrame } from '../mailbox-stream.js'
import { postArmorOneEntryAtATime } from '../nodes.js'
import { base64ToUtf8, keccakUtf8, utf8ToBase64 } from '../crypto.js'
import { armorToString, buildPostBody, encryptOpaqueVoiceCommand, encryptRouteCommand, encryptVoiceChunkLiteral, wrapArmorToEntryRoute, wrapArmorToMailboxWork } from '../envelope.js'
import {
	VOICE_KIND_AUDIO,
	VOICE_KIND_CONTROL,
	VOICE_KIND_VIDEO,
	aesDecryptV1,
	aesEncryptV1,
	base64ToBytes,
	locatorFromSessionId,
	openVoiceChunk,
	sealVoiceChunk,
} from '../voice-channel-v2.js'
import { buildVoiceListenV3, type VoiceCallV3Config, type VoiceOwnChannel } from '../voice-v3.js'

/** Largest page frame payload (base64) a v3 chunk can carry. */
const VOICE_MAX_FRAME_B64_V3 = 12_000

/** Callbacks the worker entry wires to `postMessage`. */
/** One v3 channel: locator and keys as bytes. */
type VoiceV3Chan = { sid: string; locator: Uint8Array; key: Uint8Array; wk: Uint8Array }

/** Voice protocol v3 call state in the worker (memory only, never logged). */
type VoiceV3State = {
	cfg: VoiceCallV3Config
	uiKey: Uint8Array
	/** Domains of both mailboxes: never a relay or an entry for this call. */
	avoidDomains: Set<string>
	own: Record<'voice' | 'video', VoiceV3Chan & {
		wire: VoiceOwnChannel
		relay: NodeInfo
		controller: AbortController | null
		ready: boolean
		reopenTimer: ReturnType<typeof setTimeout> | null
		reopenAttempt: number
	}>
	peer: Record<'voice' | 'video', VoiceV3Chan & { relay: NodeInfo | null }>
	/** The peer knows our relays (callee: from the accept; caller: after channel_ready). */
	relaysAnnounced: boolean
	announcing: boolean
	txOk: number
	rx: number
	miss: number
	stopped: boolean
}

export interface GossipEmit {
	message(line: string, armorHash: string | undefined, plain: boolean, viaDomain?: string): void
	voiceFrame(payload: Record<string, unknown>): void
	status(status: StatusEvent['status'], detail?: string): void
	log(level: 'info' | 'warn' | 'error', message: string): void
	presence(payload: PresenceEvent): void
}

interface TimeoutConfig {
	connectTimeout: number
	idleTimeout: number
	readOperationTimeout: number
	retryDelay: number
}

const GOSSIP_STOP_REASONS = new Set([
	'root_stop',
	'replaced_by_new_connection',
	'component_unmount',
	'relaunching',
	'connect_failed',
	'foreground_resume',
	'background_pause',
	'destroy',
])

function extractGossipListingBlockHeight(payload: unknown): string | null {
	if (!payload || typeof payload !== 'object') return null
	const epoch = (payload as Record<string, unknown>).epoch
	if (epoch == null) return null
	if (typeof epoch === 'number' && Number.isFinite(epoch)) return String(Math.trunc(epoch))
	if (typeof epoch === 'string' && epoch.trim()) return epoch.trim()
	return null
}

function isGossipListingLivenessFrame(payload: unknown): boolean {
	if (!payload || typeof payload !== 'object') return false
	const row = payload as Record<string, unknown>
	return typeof row.ipaddress === 'string' || 'nodeWallets' in row
}

const INBOUND_WRAPPER_KEYS = ['data', 'message', 'payload', 'body', 'text'] as const

function findInboundArmor(value: unknown, depth = 0): string {
	if (depth > 5) return ''
	if (typeof value === 'string') {
		const text = value.trim()
		if (/^-----BEGIN PGP MESSAGE-----/i.test(text)) return text
		if (text.startsWith('{') || text.startsWith('[')) {
			try {
				return findInboundArmor(JSON.parse(text), depth + 1)
			} catch {
				return ''
			}
		}
		// A few mailbox relays wrap the armor in base64 before placing it in
		// their JSON envelope. Decode only bounded, plausible base64 strings;
		// never treat arbitrary text as a candidate.
		if (text.length >= 32 && /^[A-Za-z0-9+/=_-]+$/.test(text)) {
			try {
				const normalized = text.replace(/-/g, '+').replace(/_/g, '/')
				const decoded = base64ToUtf8(normalized).trim()
				if (decoded && decoded !== text) {
					return findInboundArmor(decoded, depth + 1)
				}
			} catch {
				/* not base64 */
			}
		}
	}
	if (!value || typeof value !== 'object') return ''
	const row = value as Record<string, unknown>
	for (const key of INBOUND_WRAPPER_KEYS) {
		const found = findInboundArmor(row[key], depth + 1)
		if (found) return found
	}
	return ''
}

function parseInboundJson(value: string): unknown {
	let current: unknown = value
	for (let depth = 0; depth <= 5; depth += 1) {
		if (typeof current !== 'string') return current
		const text = current.trim()
		try {
			const parsed = JSON.parse(text) as unknown
			if (parsed && typeof parsed === 'object') return parsed
		} catch {
			/* try base64 below */
		}
		try {
			const decoded = base64ToUtf8(text).trim()
			if (decoded && decoded !== text) {
				current = decoded
				continue
			}
		} catch {
			/* not base64 */
		}
		return current
	}
	return current
}

export class GossipCore {
	private cfg: WorkerInitPayload | null = null
	private nodes: NodeInfo[] = []
	private routes: ChatRoute[] = []
	private wallet: ethers.Wallet | null = null
	private pgpPrivateKey: PrivateKey | null = null
	private userPgpKeyID = ''
	private listenController: AbortController | null = null
	/** This listen's mailbox stream key (memory only, never logged). */
	private listenStreamKey: CryptoKey | null = null
	private listenStreamFailures = 0
	/**
	 * Voice protocol v3 call (paid channels): this side's voice and video SSEs on
	 * relays it picked, and the peer's two channels it sends to. Incoming
	 * chunks are re-keyed to the page's own AES key.
	 */
	private voiceV3: VoiceV3State | null = null
	/** v3 state after a stop: a reconnect reopens the same channels. */
	private voiceV3Retained: VoiceV3State | null = null
	private lastActivityAt = 0
	private paused = false
	private ackContext: {
		routerArmoredPublicKey: string
		entryNodes: NodeInfo[]
		mailboxDomains: string[]
	} | null = null

	constructor(private readonly emit: GossipEmit) {}

	async init(payload: WorkerInitPayload): Promise<void> {
		this.cfg = payload
		this.nodes = payload.nodes || []
		this.routes = payload.routes || []
		this.emit.log(
			'info',
			`chat worker init pgpArmor=${payload.identity.pgpPrivateKeyArmored.length} passphrase=${payload.identity.pgpPassphrase ? 'set' : 'empty'}`,
		)
		const pkHex = payload.identity.privateKeyHex.startsWith('0x')
			? payload.identity.privateKeyHex
			: `0x${payload.identity.privateKeyHex}`
		this.wallet = new ethers.Wallet(pkHex)
		const pk = await readPrivateKey({ armoredKey: payload.identity.pgpPrivateKeyArmored })
		this.emit.log('info', `chat worker pgp key decrypted=${pk.isDecrypted()}`)
		this.pgpPrivateKey = pk.isDecrypted()
			? pk
			: await decryptKey({ privateKey: pk, passphrase: payload.identity.pgpPassphrase || '' })
		this.emit.log('info', 'chat worker pgp decrypt ready')
		if (payload.identity.pgpPublicKeyArmored) {
			try {
				const keyObj = await readKey({ armoredKey: payload.identity.pgpPublicKeyArmored })
				this.userPgpKeyID = keyObj.getKeyIDs()[1].toHex().toUpperCase()
			} catch {
				/* keyID optional */
			}
		}
		this.paused = false
		await this.startListen()
	}

	setNodes(nodes: NodeInfo[]): void {
		if (nodes?.length) this.nodes = nodes
	}

	setRoutes(routes: ChatRoute[]): void {
		this.routes = routes || []
	}

	pause(): void {
		this.paused = true
		this.clearListen('background_pause')
		this.parkVoiceV3()
		this.lastActivityAt = 0
		this.emit.status('paused')
	}

	resume(): void {
		if (!this.paused && this.listenController && !this.listenController.signal.aborted) return
		this.paused = false
		void this.startListen()
	}

	destroy(): void {
		this.clearListen('destroy')
		this.parkVoiceV3()
		this.voiceV3Retained = null
		this.wallet = null
		this.pgpPrivateKey = null
		this.cfg = null
	}

	private clearListen(reason: string): void {
		if (this.listenController) {
			try {
				this.listenController.abort(reason)
			} catch {
				/* ignore */
			}
			this.listenController = null
		}
	}

	// ---- Listen (dedicated Mailbox B route, entry C ≠ B) -------------------------
	private async startListen(): Promise<void> {
		if (this.paused) return
		if (!this.cfg || !this.wallet || !this.pgpPrivateKey) return
		if (this.listenController && !this.listenController.signal.aborted) {
			this.emit.log('info', 'listen skipped: SSE already live')
			return
		}
		this.listenController = null

		// Resolve mailbox B route from the identity's own route (host injects own route key).
		const ownRouteKey = this.cfg.identity.ownRouteArmoredPublicKey || ''
		const routeNodes = pickRouteNodesByArmoredKey(this.nodes, ownRouteKey)
		if (!ownRouteKey || !routeNodes.length) {
			// Ask host to refresh nodes; retry shortly.
			this.emit.log('warn', 'listen: no route node for own mailbox key; awaiting nodes')
			this.emit.status('reconnecting', 'awaiting_route_nodes')
			setTimeout(() => void this.startListen(), 6_000)
			return
		}
		const mailboxDomains = new Set(routeNodes.map((n) => n.domain))

		this.emit.status('connecting')
		const controller = new AbortController()
		this.listenController = controller
		const rootSignal = controller.signal

		try {
			const instanceId =
				typeof crypto.randomUUID === 'function'
					? crypto.randomUUID()
					: utf8ToBase64(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
			// Fresh stream key per listen: B seals every frame with it, so the
			// entry relaying the SSE cannot read the recipient key ID.
			const streamKey = await createMailboxStreamKey()
			const innerArmor = await encryptRouteCommand(
				this.wallet,
				{
					command: 'mailbox_listen',
					walletAddress: this.wallet.address,
					instanceId,
					streamKey: streamKey.base64,
				},
				ownRouteKey,
			)
			this.listenStreamKey = streamKey.key
			this.listenStreamFailures = 0

			const entryCandidates = this.nodes.filter((n) => !mailboxDomains.has(n.domain))
			const healthyNodes = await pickHealthyGossipNodes(entryCandidates.length ? entryCandidates : this.nodes)
			if (!healthyNodes.length) {
				this.emit.log('warn', 'listen: no healthy entry C; retry')
				this.emit.status('reconnecting', 'no_entry_c')
				this.clearListen('connect_failed')
				setTimeout(() => void this.startListen(), 6_000)
				return
			}
			this.ackContext = {
				routerArmoredPublicKey: ownRouteKey,
				entryNodes: healthyNodes,
				mailboxDomains: [...mailboxDomains],
			}

			this.spawnGossip(healthyNodes, innerArmor, rootSignal)
		} catch (ex) {
			this.emit.log('error', `startListen error: ${(ex as Error)?.message ?? String(ex)}`)
			this.clearListen('connect_failed')
			this.emit.status('error', (ex as Error)?.message)
			setTimeout(() => void this.startListen(), 6_000)
		}
	}

	private spawnGossip(
		nodes: NodeInfo[],
		innerArmor: string,
		rootSignal: AbortSignal,
		timeoutConfig?: Partial<TimeoutConfig>,
		reconnectAttempt = 0,
	): void {
		if (rootSignal.aborted) return
		if (!nodes.length) return
		const node = getRandomNode(nodes)!
		const config: TimeoutConfig = {
			connectTimeout: 12_000,
			// Mailbox B keepalives are bounded at 60–180s. Keep enough margin
			// for transport/proxy jitter before declaring the SSE idle.
			idleTimeout: 240_000,
			readOperationTimeout: 20_000,
			retryDelay: 2_000,
			...timeoutConfig,
		}
		const url = postUrl(node.domain)
		const controller = new AbortController()
		const onRootAbort = () => controller.abort('root_stop')
		rootSignal.addEventListener('abort', onRootAbort)

		let isRelaunching = false
		const triggerRelaunch = (reason?: string) => {
			if (rootSignal.aborted) return
			if (isRelaunching) return
			isRelaunching = true
			rootSignal.removeEventListener('abort', onRootAbort)
			try {
				controller.abort('relaunching')
			} catch {
				/* ignore */
			}
			const nextAttempt = reconnectAttempt + 1
			const delay = Math.min(30_000, Math.round(config.retryDelay * Math.pow(1.6, Math.min(nextAttempt, 8))))
			setTimeout(() => {
				if (rootSignal.aborted) return
				this.emit.log('info', `reconnecting entry C attempt=${nextAttempt} reason=${reason || 'stream_end'}`)
				const remaining = nodes.filter((n) => n.domain !== node.domain)
				this.spawnGossip(remaining.length ? remaining : nodes, innerArmor, rootSignal, timeoutConfig, nextAttempt)
			}, delay)
		}

		let connectTimer: ReturnType<typeof setTimeout> | null = null
		let idleTimer: ReturnType<typeof setTimeout> | null = null
		const resetIdle = () => {
			if (idleTimer) clearTimeout(idleTimer)
			idleTimer = setTimeout(() => controller.abort('idle_timeout'), config.idleTimeout)
		}

		void (async () => {
			let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
			let pendingRead: Promise<ReadableStreamReadResult<Uint8Array>> | null = null
			try {
				const armored =
					this.cfg?.runtime.outerWrap === false
						? innerArmor
						: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
				connectTimer = setTimeout(() => controller.abort('connect_timeout'), config.connectTimeout)
				const res = await fetch(url, {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json;charset=UTF-8',
						Accept: 'text/event-stream',
						Connection: 'keep-alive',
					},
					body: JSON.stringify(buildPostBody(armored)),
					signal: controller.signal,
					cache: 'no-store',
				})
				if (connectTimer) clearTimeout(connectTimer)
				if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`)
				markGossipNodeHealthy(node.domain)
				this.lastActivityAt = Date.now()
				reconnectAttempt = 0
				this.emit.status('listening')
				reader = res.body.getReader()
				const decoder = new TextDecoder('utf-8')
				let buffer = ''
				resetIdle()

				while (true) {
					// eslint-disable-next-line no-throw-literal -- string stop-reason protocol (see resolveAbortReason)
					if (rootSignal.aborted) throw 'root_stop'
					if (controller.signal.aborted) throw controller.signal.reason
					let readResult: ReadableStreamReadResult<Uint8Array>
					let readTimer: ReturnType<typeof setTimeout> | undefined
					try {
						if (!pendingRead) pendingRead = reader.read()
						const timeoutPromise = new Promise<never>((_, reject) => {
							readTimer = setTimeout(() => reject(new Error('read_operation_timeout')), config.readOperationTimeout)
						})
						readResult = await Promise.race([pendingRead, timeoutPromise])
						pendingRead = null
					} catch (readErr: unknown) {
						if ((readErr as Error)?.message === 'read_operation_timeout') {
							// eslint-disable-next-line no-throw-literal -- string stop-reason protocol (see resolveAbortReason)
							if (rootSignal.aborted) throw 'root_stop'
							if (controller.signal.aborted) throw controller.signal.reason
							continue
						}
						pendingRead = null
						throw readErr
					} finally {
						if (readTimer) clearTimeout(readTimer)
					}

					const { value, done } = readResult
					if (done) break
					resetIdle()
					reconnectAttempt = 0
					this.lastActivityAt = Date.now()
					buffer += decoder.decode(value, { stream: true })

					let idx: number
					while ((idx = buffer.indexOf('\r\n\r\n')) !== -1 || (idx = buffer.indexOf('\n\n')) !== -1) {
						const isFour = buffer.substring(idx, idx + 4) === '\r\n\r\n'
						const separatorLen = isFour ? 4 : 2
						const block = buffer.slice(0, idx)
						buffer = buffer.slice(idx + separatorLen)
						const lines = block.split('\n')
						const dataLines = lines.filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart())
						const payload = (dataLines.length ? dataLines.join('\n') : block).trim()
						if (!payload) continue
						const frame = await this.openListenFrame(payload)
						if (!frame) continue
						await this.handleInbound(frame, node.domain, rootSignal)
					}
				}
				triggerRelaunch('server_closed')
			} catch (err: unknown) {
				if (connectTimer) clearTimeout(connectTimer)
				if (idleTimer) clearTimeout(idleTimer)
				const msg = this.resolveAbortReason(err, controller, rootSignal)
				if (GOSSIP_STOP_REASONS.has(msg)) return
				if ((err as { name?: string })?.name === 'AbortError' && rootSignal.aborted) return
				if ((err as { name?: string })?.name !== 'AbortError') {
					this.emit.log('warn', `SSE error (${node.domain}): ${msg}`)
				}
				if (msg === 'connect_timeout' || msg === 'idle_timeout' || msg === 'Failed to fetch') {
					markGossipNodeBad(node.domain)
				}
				triggerRelaunch(msg)
			} finally {
				rootSignal.removeEventListener('abort', onRootAbort)
				if (reader) {
					try {
						await reader.cancel()
						reader.releaseLock()
					} catch {
						/* ignore */
					}
				}
			}
		})()
	}

	private resolveAbortReason(err: unknown, controller: AbortController, rootSignal: AbortSignal): string {
		if (typeof err === 'string' && err) return err
		const signalReason = controller.signal.reason ?? rootSignal.reason
		if (typeof signalReason === 'string' && signalReason) return signalReason
		if (err && typeof err === 'object' && 'message' in err && typeof (err as Error).message === 'string') {
			return (err as Error).message
		}
		return 'unknown'
	}

	/**
	 * Open one mailbox SSE frame with this listen's stream key. Every mailbox
	 * seals every frame; anything else (plain JSON, a frame that does not open)
	 * is dropped. Contents are never logged.
	 */
	private async openListenFrame(payload: string): Promise<string | null> {
		const key = this.listenStreamKey
		const opened = key && isSealedMailboxFrame(payload) ? await openMailboxStreamFrame(key, payload) : null
		if (opened === null) {
			this.listenStreamFailures++
			this.emit.log('warn', `mailbox frame did not open (${this.listenStreamFailures})`)
			return null
		}
		this.listenStreamFailures = 0
		return opened
	}

	private async handleInbound(rawData: string, viaDomain: string, _rootSignal: AbortSignal): Promise<void> {
		const trimmedRaw = rawData.trim()
		let data: Record<string, unknown> | null = null
		try {
			const parsed = JSON.parse(trimmedRaw) as unknown
			if (parsed && typeof parsed === 'object') {
				data = parsed as Record<string, unknown>
			}
		} catch {
			// Some mailbox/entry implementations deliver the SSE `data:` value
			// as the armored PGP message itself. Keep that compatibility path;
			// do not require JSON before attempting decryption.
		}
		if (data && isGossipListingLivenessFrame(data) && extractGossipListingBlockHeight(data)) {
			// Liveness/listing frame: no business payload, but proves the SSE is alive.
			// Refresh internal activity + surface a heartbeat so the host can keep its
			// own foreground/background staleness timer fresh (parity with the old
			// main-thread noteGossipActivity() that fired on every frame).
			this.lastActivityAt = Date.now()
			this.emit.status('listening', 'heartbeat')
			return
		}
		if (data?.type === 'mailbox_keepalive') {
			this.lastActivityAt = Date.now()
			this.emit.status('listening', 'heartbeat')
			return
		}
		try {
			// Mailbox relays can add several JSON envelopes. Walk only a bounded
			// set of wrapper keys; never log or forward the plaintext/ciphertext.
			const armored = findInboundArmor(data ?? trimmedRaw)
			if (armored && /^-----BEGIN PGP MESSAGE-----/i.test(armored)) {
				this.emit.log('info', `inbound PGP candidate bytes=${armored.length} via=${viaDomain}`)
				const msg = await readMessage({ armoredMessage: armored })
				const { data: decrypted } = await decrypt({ message: msg, decryptionKeys: this.pgpPrivateKey! })
				const decryptedString = typeof decrypted === 'string' ? decrypted : String(decrypted)
				// Senders historically used both base64(JSON) and JSON directly.
				// Normalize both, including bounded nested data/message wrappers.
				const parsed = parseInboundJson(decryptedString)
				const kkk =
					typeof parsed === 'string'
						? parsed
						: JSON.stringify(parsed)
				this.emit.log(
					'info',
					`inbound PGP decrypted chars=${kkk.length} json=${kkk.trim().startsWith('{')}`,
				)
				const armorHash = keccakUtf8(armored)
				let line = kkk
				try {
					const env = JSON.parse(kkk) as Record<string, unknown>
					if (env && typeof env === 'object') {
						env._beamioPgpArmorHash = armorHash
						line = JSON.stringify(env)
					}
				} catch {
					/* keep raw */
				}
				this.emit.message(line, armorHash, false, viaDomain)
			} else if (data && data.from && data.text != null && data.signMessage) {
				this.emit.message(JSON.stringify(data), undefined, true, viaDomain)
			}
		} catch (ex: unknown) {
			const msg = (ex as Error)?.message ?? String(ex)
			if (msg.includes('No decryption key packets found')) {
				this.emit.log('warn', 'inbound PGP is not for this listen key (stale contact publicArmored or wrong recipient)')
				return
			}
			this.emit.log('warn', `inbound parse error: ${msg}`)
		}
	}

	// ---- Send (recipient EOA user PGP, entry A ≠ B, wrap to each A) ------------
	async send(to: ChatRoute, text: string, opts?: { beamioNoPush?: boolean }): Promise<boolean> {
		if (!this.wallet) throw new Error('not initialised')
		const pgpPublic = to.userPublicKeyArmored?.trim()
		if (!pgpPublic) {
			this.emit.log('error', 'send: missing recipient userPublicKeyArmored')
			return false
		}
		const signMessage = await this.wallet.signMessage(text)
		const message = { timestamp: Date.now(), text, from: this.wallet.address, signMessage }
		let innerArmor: string
		try {
			const encObj = {
				message: await createMessage({ text: utf8ToBase64(JSON.stringify(message)) }),
				encryptionKeys: await readKey({ armoredKey: pgpPublic }),
				config: { preferredCompressionAlgorithm: enums.compression.zlib },
			}
			innerArmor = await encrypt(encObj)
		} catch (ex: unknown) {
			this.emit.log('error', `send encrypt error: ${(ex as Error)?.message ?? String(ex)}`)
			return false
		}
		// Always wrap to the recipient's mailbox B: the entry then sees only B's
		// route key ID, never the recipient's key ID. No route, no send.
		const mailboxKey = to.routerArmoredPublicKey?.trim()
		if (!mailboxKey) {
			this.emit.log('error', 'send: recipient mailbox unknown (routerArmoredPublicKey); not sent')
			return false
		}
		try {
			innerArmor = await wrapArmorToMailboxWork(innerArmor, mailboxKey, opts?.beamioNoPush ? { NoPush: true } : undefined)
		} catch (ex: unknown) {
			this.emit.log('error', `send mailbox wrap error: ${(ex as Error)?.message ?? String(ex)}`)
			return false
		}
		const mailboxDomains = new Set(pickRouteNodesByArmoredKey(this.nodes, mailboxKey).map((n) => n.domain))
		return this.postToEntries(innerArmor, mailboxDomains)
	}

	/**
	 * POST armor through one entry at a time (never the same ciphertext to
	 * several entries at once); the next entry only after a clear failure.
	 * Voice frames pass `{ fanout: 1 }`: at most two entries.
	 */
	private async postToEntries(
		innerArmor: string,
		excludeDomains: Set<string>,
		options?: { fanout?: number },
	): Promise<boolean> {
		// Rule 19: never the recipient's mailbox, never our own mailbox.
		const ownRoute = this.cfg?.identity.ownRouteArmoredPublicKey || ''
		const exclude = new Set([
			...excludeDomains,
			...(ownRoute ? pickRouteNodesByArmoredKey(this.nodes, ownRoute).map((n) => n.domain) : []),
		])
		const result = await postArmorOneEntryAtATime({
			nodes: this.nodes,
			exclude,
			maxAttempts: (options?.fanout ?? 2) <= 1 ? 2 : undefined,
			buildBody: async (node) => {
				const armored =
					this.cfg?.runtime.outerWrap === false
						? innerArmor
						: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
				return JSON.stringify(buildPostBody(armored))
			},
		})
		if (!result.ok) this.emit.log('warn', `post failed after ${result.attempts} entr${result.attempts === 1 ? 'y' : 'ies'}`)
		return result.ok
	}

	// ---- Presence (wallet_online_query, encrypt to mailbox B, POST via C ≠ B) --
	async queryPresence(contacts: ChatRoute[]): Promise<Record<string, boolean>> {
		const out: Record<string, boolean> = {}
		if (!this.wallet || !contacts.length) return out
		await Promise.all(
			contacts.map(async (c) => {
				const addr = (c.address || '').trim().toLowerCase()
				const route = (c.routerArmoredPublicKey || '').trim()
				if (!addr || !ethers.isAddress(addr) || !route) return
				const routeNodes = pickRouteNodesByArmoredKey(this.nodes, route)
				const mailboxDomains = new Set(routeNodes.map((n) => n.domain).filter(Boolean))
				const r = await this.walletOnlineQuery(addr, route, mailboxDomains)
				if (r?.ok) out[addr] = r.online
			}),
		)
		this.emit.presence({ online: out })
		return out
	}

	/**
	 * After presence: whether the contact mailbox has a registered native shell
	 * (iOS, Android, Windows, Linux, or macOS) that push can wake.
	 * null = untrusted; do not clear the last trusted answer.
	 */
	async queryNativeWake(contact: ChatRoute): Promise<boolean | null> {
		if (!this.wallet) return null
		const addr = (contact.address || '').trim()
		const route = (contact.routerArmoredPublicKey || '').trim()
		if (!addr || !ethers.isAddress(addr) || !route) return null
		const routeNodes = pickRouteNodesByArmoredKey(this.nodes, route)
		const mailboxDomains = new Set(routeNodes.map((n) => n.domain).filter(Boolean))
		const r = await this.walletNativeWakeQuery(addr, route, mailboxDomains)
		if (!r?.ok) return null
		return r.nativeWakeable
	}

	private async walletOnlineQuery(
		targetWallet: string,
		routerArmoredPublicKey: string,
		mailboxDomains: Set<string>,
	): Promise<{ ok: boolean; online: boolean } | null> {
		if (!this.wallet) return null
		try {
			const timestamp = Math.floor(Date.now() / 1000)
			const command = {
				command: 'wallet_online_query',
				walletAddress: this.wallet.address,
				targetWallet: ethers.getAddress(targetWallet),
				timestamp,
			}
			const innerArmor = await encryptRouteCommand(this.wallet, command, routerArmoredPublicKey)
			const pool = this.nodes.filter((n) => n?.domain && !mailboxDomains.has(n.domain))
			if (!pool.length) return null
			const entries = await pickGossipEntryNodesForSend(pool, 4, mailboxDomains)
			const targets = entries.length ? entries : getRandomNodes(pool, Math.min(4, pool.length))
			if (!targets.length) return null
			const results = await Promise.all(
				targets.map(async (node) => {
					const url = postUrl(node.domain)
					try {
						const armored =
							this.cfg?.runtime.outerWrap === false
								? innerArmor
								: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
						const res = await postWithTimeout(
							url,
							{
								method: 'POST',
								headers: { 'Content-Type': 'application/json' },
								body: JSON.stringify(buildPostBody(armored)),
								referrerPolicy: 'no-referrer',
							},
							10_000,
						)
						const text = (await res.text()).trim()
						if (!text) return null
						try {
							return JSON.parse(text)
						} catch {
							const m = text.match(/\{[\s\S]*\}/)
							return m ? JSON.parse(m[0]) : null
						}
					} catch {
						return null
					}
				}),
			)
			for (const r of results) {
				if (r && typeof r === 'object' && (r as { ok?: boolean }).ok === true) {
					return { ok: true, online: !!(r as { online?: boolean }).online }
				}
			}
			return null
		} catch {
			return null
		}
	}

	private async walletNativeWakeQuery(
		targetWallet: string,
		routerArmoredPublicKey: string,
		mailboxDomains: Set<string>,
	): Promise<{ ok: boolean; nativeWakeable: boolean } | null> {
		if (!this.wallet) return null
		try {
			const timestamp = Math.floor(Date.now() / 1000)
			const command = {
				command: 'wallet_native_wake_query',
				walletAddress: this.wallet.address,
				targetWallet: ethers.getAddress(targetWallet),
				timestamp,
			}
			const innerArmor = await encryptRouteCommand(this.wallet, command, routerArmoredPublicKey)
			const pool = this.nodes.filter((n) => n?.domain && !mailboxDomains.has(n.domain))
			if (!pool.length) return null
			const entries = await pickGossipEntryNodesForSend(pool, 4, mailboxDomains)
			const targets = entries.length ? entries : getRandomNodes(pool, Math.min(4, pool.length))
			if (!targets.length) return null
			const results = await Promise.all(
				targets.map(async (node) => {
					const url = postUrl(node.domain)
					try {
						const armored =
							this.cfg?.runtime.outerWrap === false
								? innerArmor
								: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
						const res = await postWithTimeout(
							url,
							{
								method: 'POST',
								headers: { 'Content-Type': 'application/json' },
								body: JSON.stringify(buildPostBody(armored)),
								referrerPolicy: 'no-referrer',
							},
							10_000,
						)
						const text = (await res.text()).trim()
						if (!text) return null
						try {
							return JSON.parse(text)
						} catch {
							const m = text.match(/\{[\s\S]*\}/)
							return m ? JSON.parse(m[0]) : null
						}
					} catch {
						return null
					}
				}),
			)
			for (const r of results) {
				if (r && typeof r === 'object' && (r as { ok?: boolean }).ok === true) {
					return { ok: true, nativeWakeable: !!(r as { nativeWakeable?: boolean }).nativeWakeable }
				}
			}
			return null
		} catch {
			return null
		}
	}

	/** Encrypt a mailbox command (e.g. gossip_delivery_ack) to route B and POST via entry C ≠ B. */
	async postMailboxCommand(
		routerArmoredPublicKey: string,
		command: Record<string, unknown>,
	): Promise<boolean> {
		if (!this.wallet) return false
		try {
			const innerArmor = await encryptRouteCommand(this.wallet, command, routerArmoredPublicKey)
			const mailboxDomains = new Set(
				pickRouteNodesByArmoredKey(this.nodes, routerArmoredPublicKey).map((n) => n.domain),
			)
			return this.postToEntries(innerArmor, mailboxDomains)
		} catch (ex) {
			this.emit.log('warn', `postMailboxCommand error: ${(ex as Error)?.message ?? String(ex)}`)
			return false
		}
	}

	async postOwnMailboxCommand(command: Record<string, unknown>): Promise<boolean> {
		const route = this.cfg?.identity.ownRouteArmoredPublicKey || ''
		if (!route) return false
		return this.postMailboxCommand(route, command)
	}

	/**
	 * The only way an offer travels: `voice_offer_store` with `push: 1` to the
	 * callee mailbox. The command is opaque (sessionId is the capability),
	 * encrypted to the callee mailbox route key and posted through an entry that
	 * is neither mailbox. That mailbox stores the offer, writes it to the callee's
	 * live sessions and rings the callee (found from the offer's recipient key
	 * ID). It never decrypts `offerArmor`; it is callee user-PGP ciphertext.
	 */
	async sendVoiceOffer(args: {
		callId: string
		sessionId: string
		expiresAt: number
		offerArmor: string
		calleeRoute: string
		pushTimestamp: number
	}): Promise<{ ok: boolean; pushed: boolean }> {
		try {
			const inner = await encryptOpaqueVoiceCommand({
				command: 'voice_offer_store',
				callId: args.callId,
				sessionId: args.sessionId,
				offerArmor: args.offerArmor,
				expiresAt: args.expiresAt,
				push: 1,
				pushTimestamp: args.pushTimestamp,
				timestamp: Math.floor(Date.now() / 1000),
			}, args.calleeRoute)
			if (!inner.includes('-----BEGIN PGP MESSAGE-----')) return { ok: false, pushed: false }
			const mailboxDomains = new Set([
				...pickRouteNodesByArmoredKey(this.nodes, args.calleeRoute).map((n) => n.domain),
				...pickRouteNodesByArmoredKey(this.nodes, this.cfg?.identity.ownRouteArmoredPublicKey || '').map((n) => n.domain),
			])
			const result = await this.postVoiceCommandForJson(inner, mailboxDomains)
			const ok = result?.ok === true
			const pushed = result?.pushed === true
			this.emit.log(ok ? 'info' : 'warn', `voice offer ${ok ? 'stored' : 'failed'} delivered=${result?.delivered === true} pushed=${pushed} callId=${args.callId.slice(0, 8)}`)
			return { ok, pushed }
		} catch (ex) {
			this.emit.log('warn', `voice offer error: ${(ex as Error)?.message ?? String(ex)}`)
			return { ok: false, pushed: false }
		}
	}

	/** One voice command through up to two entries; the node's JSON answer or null. */
	private async postVoiceCommandForJson(
		innerArmor: string,
		excludeDomains: Set<string>,
	): Promise<Record<string, unknown> | null> {
		const tried = new Set(excludeDomains)
		for (let wave = 0; wave < 2; wave++) {
			const [node] = await pickGossipEntryNodesForSend(this.nodes, 1, tried)
			if (!node) return null
			tried.add(node.domain)
			try {
				const armored = this.cfg?.runtime.outerWrap === false
					? innerArmor
					: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
				const res = await postWithTimeout(postUrl(node.domain), {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(buildPostBody(armored)),
					referrerPolicy: 'no-referrer',
				}, 12_000)
				if (!res.ok) {
					markGossipNodeBad(node.domain)
					continue
				}
				markGossipNodeHealthy(node.domain)
				const text = (await res.text()).trim()
				try {
					return JSON.parse(text.slice(text.indexOf('{'))) as Record<string, unknown>
				} catch {
					return { ok: true }
				}
			} catch {
				markGossipNodeBad(node.domain)
			}
		}
		return null
	}

	async sendVoiceFrame(_routerArmoredPublicKey: string, frame: Record<string, unknown>): Promise<boolean> {
		const candidate = frame as { callId?: unknown; seq?: unknown; payload?: unknown; targetSessionId?: string; mediaKind?: string }
		if (
			typeof candidate.callId !== 'string' || !candidate.callId ||
			!Number.isSafeInteger(candidate.seq) || (candidate.seq as number) < 0 ||
			typeof candidate.payload !== 'string' || !candidate.payload ||
			candidate.payload.length > VOICE_MAX_FRAME_B64_V3
		) {
			this.emit.log('warn', `sendVoiceFrame rejected: callId=${!!candidate.callId} seq=${candidate.seq} payload=${typeof candidate.payload === 'string' ? candidate.payload.length : 0}`)
			return false
		}
		// v3 only: every frame is a metadata-free chunk on the peer's paid channel.
		const st = this.voiceV3
		if (!st || st.stopped || candidate.callId !== st.cfg.callId) {
			this.emit.log('warn', 'sendVoiceFrame: no v3 call for this frame')
			return false
		}
		try {
			const plain = await aesDecryptV1(st.uiKey, candidate.payload)
			const video = candidate.mediaKind === 'video'
			const target = video ? st.peer.video : st.peer.voice
			// The callee learns the caller's relays from voice_channel_ready_v3.
			// Until then there is nowhere to send; the page keeps going.
			if (!target.relay) return true
			const kind = video ? VOICE_KIND_VIDEO : parseVoiceControl(plain) ? VOICE_KIND_CONTROL : VOICE_KIND_AUDIO
			const ok = await this.postVoiceV3Chunk(st, target, kind, candidate.seq as number, plain)
			return ok
		} catch (ex) {
			this.emit.log('warn', `voice v3 send error: ${(ex as Error)?.message ?? String(ex)}`)
			return false
		}
	}

	/** Seal one chunk for a peer channel and post it through one entry. */
	private async postVoiceV3Chunk(
		st: VoiceV3State,
		target: VoiceV3State['peer']['voice'],
		kind: number,
		seq: number,
		plain: Uint8Array,
	): Promise<boolean> {
		const relay = target.relay
		if (!relay) return false
		const literal = await sealVoiceChunk({
			sessionKey: target.key,
			locator: target.locator,
			writeKey: target.wk,
			kind,
			seq,
			captureMs: Date.now(),
			data: plain,
		})
		const inner = await encryptVoiceChunkLiteral(literal, relay.armoredPublicKey)
		const result = await this.postVoiceChunk(inner, new Set([relay.domain, ...st.avoidDomains]))
		if (result.ok) {
			if (++st.txOk === 1) this.emit.log('info', 'voice v3 first chunk accepted')
			st.miss = 0
			return true
		}
		if (result.error === 'target_voice_session_not_found') {
			// The peer's channel is reconnecting. The frame is lost, the call is not.
			if (++st.miss === 1 || st.miss % 50 === 0) this.emit.log('warn', `voice v3 peer channel missing x${st.miss}`)
			return true
		}
		this.emit.log('warn', `voice v3 chunk refused ${result.error ?? ''}`)
		return false
	}

	/**
	 * One entry POST for a v2 chunk (a second entry only on a network failure).
	 * Reads the node's JSON so a refused chunk can fall back to v1.
	 */
	private async postVoiceChunk(
		innerArmor: string,
		excludeDomains: Set<string>,
	): Promise<{ ok: boolean; error?: string }> {
		const tried = new Set(excludeDomains)
		for (let wave = 0; wave < 2; wave++) {
			const [node] = await pickGossipEntryNodesForSend(this.nodes, 1, tried)
			if (!node) return { ok: false, error: 'no_entry' }
			tried.add(node.domain)
			try {
				const armored = this.cfg?.runtime.outerWrap === false
					? innerArmor
					: await wrapArmorToEntryRoute(innerArmor, node.armoredPublicKey)
				const res = await postWithTimeout(postUrl(node.domain), {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(buildPostBody(armored)),
					referrerPolicy: 'no-referrer',
				}, 12_000)
				if (!res.ok) {
					markGossipNodeBad(node.domain)
					continue
				}
				markGossipNodeHealthy(node.domain)
				const text = (await res.text()).trim()
				try {
					const body = JSON.parse(text.slice(text.indexOf('{'))) as { ok?: boolean; error?: string }
					return body.ok === false ? { ok: false, error: body.error || 'refused' } : { ok: true }
				} catch {
					return { ok: true }
				}
			} catch {
				markGossipNodeBad(node.domain)
			}
		}
		return { ok: false, error: 'network' }
	}

	/** A chunk on one of our own channels → the ordinary frame the page handles. */
	private async handleVoiceV3Chunk(st: VoiceV3State, which: 'voice' | 'video', blobB64: string): Promise<void> {
		if (st !== this.voiceV3 || !blobB64) return
		const own = st.own[which]
		try {
			const opened = await openVoiceChunk(own.key, own.locator, base64ToBytes(blobB64))
			if (++st.rx === 1) this.emit.log('info', `voice v3 first chunk rx ${which} kind=${opened.kind}`)
			if (opened.kind === VOICE_KIND_CONTROL) {
				const control = parseVoiceControl(opened.data)
				if (control?.type === 'voice_channel_ready_v3') {
					this.applyPeerVoiceRelays(st, control)
					return
				}
			}
			this.emit.voiceFrame({
				type: 'voice_frame_v1',
				callId: st.cfg.callId,
				sessionId: st.peer.voice.sid,
				seq: opened.seq,
				timestamp: opened.captureMs,
				payload: await aesEncryptV1(st.uiKey, opened.data),
				...(opened.kind === VOICE_KIND_VIDEO ? { mediaKind: 'video' } : {}),
			})
		} catch (ex) {
			this.emit.log('warn', `voice v3 chunk open failed (${which}): ${(ex as Error)?.message ?? String(ex)}`)
		}
	}

	/** The peer reports (or moves) the relays of its two channels. */
	private applyPeerVoiceRelays(st: VoiceV3State, control: Record<string, unknown>): void {
		if (String(control.callId || '') !== st.cfg.callId) return
		const firstVoice = !st.peer.voice.relay
		for (const which of ['voice', 'video'] as const) {
			const node = this.voiceRelayNode(
				String(control[which] || ''),
				String(control[`${which}Ip`] || ''),
				String(control[`${which}Key`] || ''),
			)
			if (node && !st.avoidDomains.has(node.domain)) st.peer[which].relay = node
		}
		this.emit.log('info', `voice v3 peer relays voice=${!!st.peer.voice.relay} video=${!!st.peer.video.relay}`)
		// Our own relays moved before the peer could hear about it: tell it now.
		if (firstVoice && st.peer.voice.relay && !st.relaysAnnounced) void this.sendVoiceChannelReady(st)
	}

	private voiceNodeByDomain(domain: string): NodeInfo | null {
		const want = domain.trim().toUpperCase()
		if (!want) return null
		return this.nodes.find((n) => String(n.domain || '').toUpperCase() === want) ?? null
	}

	/** A relay from our node table, else from the armored key the peer sent. */
	private voiceRelayNode(domain: string, ip: string, keyB64: string): NodeInfo | null {
		const known = this.voiceNodeByDomain(domain)
		if (known) return known
		if (!domain.trim() || !keyB64) return null
		try {
			const armor = base64ToUtf8(keyB64)
			if (!armor.includes('BEGIN PGP PUBLIC KEY')) return null
			return { region: '', ip_addr: ip, armoredPublicKey: armor, nftNumber: 0, domain: domain.trim().toUpperCase() } as NodeInfo
		} catch {
			return null
		}
	}

	/** A random relay outside both mailboxes and outside `skip`. */
	private pickVoiceRelay(avoid: Set<string>, skip: string[] = []): NodeInfo | null {
		const pool = this.nodes.filter((n) => n.domain && n.armoredPublicKey && !avoid.has(n.domain) && !skip.includes(n.domain))
		return pool.length ? pool[Math.floor(Math.random() * pool.length)] : null
	}

	private buildVoiceV3State(call: VoiceCallV3Config): VoiceV3State | null {
		const avoidDomains = new Set<string>()
		for (const route of call.avoidRoutes || []) {
			for (const n of pickRouteNodesByArmoredKey(this.nodes, route)) if (n.domain) avoidDomains.add(n.domain)
		}
		for (const n of pickRouteNodesByArmoredKey(this.nodes, this.cfg?.identity.ownRouteArmoredPublicKey || '')) if (n.domain) avoidDomains.add(n.domain)
		const chan = (c: { sid: string; key: string; wk: string }): VoiceV3Chan | null => {
			const locator = locatorFromSessionId(c.sid)
			try {
				const key = base64ToBytes(c.key)
				const wk = base64ToBytes(c.wk)
				if (!locator || key.length !== 32 || wk.length !== 32) return null
				return { sid: c.sid, locator, key, wk }
			} catch {
				return null
			}
		}
		const own = {} as VoiceV3State['own']
		const peer = {} as VoiceV3State['peer']
		for (const which of ['voice', 'video'] as const) {
			const o = chan(call.own[which])
			const p = chan(call.peer[which])
			const relay = this.voiceNodeByDomain(call.own[which].relay || '') ?? this.pickVoiceRelay(avoidDomains)
			if (!o || !p || !relay) {
				this.emit.log('warn', `voice v3 config refused (${which}) own=${!!o} peer=${!!p} relay=${!!relay}`)
				return null
			}
			own[which] = { ...o, wire: call.own[which], relay, controller: null, ready: false, reopenTimer: null, reopenAttempt: 0 }
			const peerRelay = this.voiceRelayNode(call.peer[which].relay || '', call.peer[which].relayIp || '', call.peer[which].relayKey || '')
			peer[which] = { ...p, relay: peerRelay && !avoidDomains.has(peerRelay.domain) ? peerRelay : null }
		}
		let uiKey: Uint8Array
		try {
			uiKey = base64ToBytes(call.uiKey)
		} catch {
			return null
		}
		if (uiKey.length !== 32) return null
		return {
			cfg: call, uiKey, avoidDomains, own, peer,
			relaysAnnounced: call.role === 'callee',
			announcing: false, txOk: 0, rx: 0, miss: 0, stopped: false,
		}
	}

	/**
	 * Voice protocol v3: open this side's two paid channels (voice, video). With
	 * `call` a new call starts; without it, `sessionId` must be the own voice
	 * channel of the current or last call (reconnect). Resolves once the voice
	 * channel's relay answers; the video channel opens beside it (pre-warmed).
	 */
	async startVoiceListen(sessionId: string, call?: VoiceCallV3Config): Promise<boolean> {
		if (this.paused || !this.cfg || !sessionId) {
			this.emit.log('warn', `voice listen refused early: paused=${this.paused} cfg=${!!this.cfg} session=${!!sessionId}`)
			return false
		}
		let st: VoiceV3State | null = null
		const known = [this.voiceV3, this.voiceV3Retained].find((v) => v?.own.voice.sid === sessionId) ?? null
		if (known) st = known
		else if (call) st = this.buildVoiceV3State(call)
		if (!st || st.own.voice.sid !== sessionId) {
			this.emit.log('warn', 'voice listen refused: no v3 call for this session')
			return false
		}
		if (this.voiceV3 && this.voiceV3 !== st) this.abortVoiceV3(this.voiceV3)
		this.voiceV3Retained = null
		this.voiceV3 = st
		st.stopped = false
		const [voiceOk, videoOk] = await Promise.all([
			this.openVoiceV3Channel(st, 'voice'),
			this.openVoiceV3Channel(st, 'video'),
		])
		this.emit.log(voiceOk ? 'info' : 'warn', `voice v3 listen role=${st.cfg.role} voice=${voiceOk} video=${videoOk}`)
		if (voiceOk && !st.relaysAnnounced) void this.sendVoiceChannelReady(st)
		return voiceOk && this.voiceV3 === st
	}

	/**
	 * One own channel: `voice_listen` v3 to its relay through an entry that is
	 * neither the relay nor a mailbox. A relay that refuses or never answers is
	 * replaced by another random relay (twice at most); the peer is told.
	 */
	private async openVoiceV3Channel(st: VoiceV3State, which: 'voice' | 'video', attempt = 0): Promise<boolean> {
		const own = st.own[which]
		own.controller?.abort('voice_replace')
		own.ready = false
		if (own.reopenTimer) {
			clearTimeout(own.reopenTimer)
			own.reopenTimer = null
		}
		const relay = own.relay
		let inner: string
		try {
			inner = await encryptOpaqueVoiceCommand(await buildVoiceListenV3(own.wire, relay.domain), relay.armoredPublicKey)
		} catch (ex) {
			this.emit.log('warn', `voice v3 listen build failed: ${(ex as Error)?.message ?? String(ex)}`)
			return false
		}
		if (st.stopped || st !== this.voiceV3) return false
		const exclude = new Set([relay.domain, ...st.avoidDomains])
		const pool = this.nodes.filter((n) => !exclude.has(n.domain))
		const healthy = await pickHealthyGossipNodes(pool)
		const entry = getRandomNode(healthy.length ? healthy : pool)
		if (!entry) return false
		const controller = new AbortController()
		own.controller = controller
		const outcome = await this.runVoiceV3Sse(st, which, entry, inner, controller)
		if (outcome === 'ready') {
			own.ready = true
			own.reopenAttempt = 0
			return true
		}
		if (st.stopped || st !== this.voiceV3 || controller.signal.aborted) return false
		if (outcome === 'session_conflict' && attempt === 0) {
			// The relay still holds our last SSE: close it, then reopen the same session.
			await this.unlistenVoiceV3Channel(st, which)
			return this.openVoiceV3Channel(st, which, attempt + 1)
		}
		if (attempt >= 2) return false
		const next = this.pickVoiceRelay(st.avoidDomains, [relay.domain])
		if (!next) return false
		this.emit.log('warn', `voice v3 ${which} relay failed (${outcome}); another relay`)
		own.relay = next
		const ok = await this.openVoiceV3Channel(st, which, attempt + 1)
		if (ok && st.relaysAnnounced) {
			st.relaysAnnounced = false
			void this.sendVoiceChannelReady(st)
		}
		return ok
	}

	/**
	 * Runs one SSE until it closes. Resolves at the relay's first answer:
	 * `ready`, a refusal error from the relay, or `failed`.
	 */
	private runVoiceV3Sse(
		st: VoiceV3State,
		which: 'voice' | 'video',
		entry: NodeInfo,
		inner: string,
		controller: AbortController,
	): Promise<string> {
		const sessionId = st.own[which].sid
		return new Promise<string>((resolve) => {
			let settled = false
			const settle = (v: string) => {
				if (settled) return
				settled = true
				clearTimeout(timer)
				resolve(v)
			}
			const timer = setTimeout(() => settle('timeout'), 12_000)
			controller.signal.addEventListener('abort', () => settle('aborted'), { once: true })
			void (async () => {
				let opened = false
				try {
					const armored = this.cfg?.runtime.outerWrap === false ? inner : await wrapArmorToEntryRoute(inner, entry.armoredPublicKey)
					const res = await fetch(postUrl(entry.domain), {
						method: 'POST',
						headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream', Connection: 'keep-alive' },
						body: JSON.stringify(buildPostBody(armored)),
						signal: controller.signal,
						cache: 'no-store',
					})
					if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`)
					const reader = res.body.getReader()
					const decoder = new TextDecoder()
					let buffer = ''
					const takeBlock = (): string | null => {
						const crlf = buffer.indexOf('\r\n\r\n')
						const lf = buffer.indexOf('\n\n')
						if (crlf < 0 && lf < 0) return null
						const cut = crlf >= 0 && (lf < 0 || crlf <= lf) ? crlf : lf
						const block = buffer.slice(0, cut)
						buffer = buffer.slice(cut + (cut === crlf ? 4 : 2))
						return block
					}
					while (!controller.signal.aborted) {
						const { value, done } = await reader.read()
						if (done) break
						buffer += decoder.decode(value, { stream: true })
						let block: string | null
						while ((block = takeBlock()) !== null) {
							const payload = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n').trim()
							if (!payload) continue
							try {
								const frame = JSON.parse(payload) as Record<string, unknown>
								if (frame.t === 'c' && typeof frame.d === 'string') {
									void this.handleVoiceV3Chunk(st, which, frame.d)
								} else if (frame.type === 'voice_ready' && frame.ok === true && String(frame.sessionId || '') === sessionId) {
									if (Number(frame.listen) !== 3) {
										this.emit.log('warn', `voice v3 ${which} relay is not v3`)
										settle('not_v3')
										controller.abort('voice_not_v3')
										break
									}
									opened = true
									this.emit.log('info', `voice v3 ${which} ready`)
									settle('ready')
								}
							} catch { /* malformed frame */ }
						}
					}
					// A refusal is a plain JSON body, not an SSE event.
					if (!opened) {
						const rest = buffer.trim()
						try {
							const body = JSON.parse(rest.slice(rest.indexOf('{'))) as { ok?: boolean; error?: string }
							if (body.ok === false) {
								this.emit.log('warn', `voice v3 ${which} refused: ${body.error ?? ''}`)
								settle(String(body.error || 'refused'))
							}
						} catch { /* not JSON */ }
					}
					settle('closed')
					await reader.cancel().catch(() => {})
				} catch (ex) {
					if (!controller.signal.aborted) this.emit.log('warn', `voice v3 ${which} SSE failed: ${(ex as Error)?.message ?? String(ex)}`)
					settle('failed')
				}
				if (opened && !controller.signal.aborted && st === this.voiceV3 && !st.stopped) {
					st.own[which].ready = false
					this.emit.log('warn', `voice v3 ${which} closed`)
					// The page reconnects the voice channel; the video channel reopens here.
					if (which === 'video') this.scheduleVideoReopen(st)
				}
			})()
		})
	}

	private scheduleVideoReopen(st: VoiceV3State): void {
		const own = st.own.video
		if (own.reopenTimer) return
		const delay = Math.min(8_000, 1_000 * 2 ** own.reopenAttempt)
		own.reopenAttempt += 1
		own.reopenTimer = setTimeout(() => {
			own.reopenTimer = null
			if (st !== this.voiceV3 || st.stopped || own.ready) return
			void this.openVoiceV3Channel(st, 'video').then((ok) => {
				if (!ok && st === this.voiceV3 && !st.stopped) this.scheduleVideoReopen(st)
			})
		}, delay)
	}

	/**
	 * `voice_channel_ready_v3` on the peer's voice channel: the relays of our two
	 * channels. The caller sends it once both are open; either side sends it
	 * again after moving a channel to another relay. Retried every 300 ms for
	 * 10 s while the peer's channel is still opening.
	 */
	private async sendVoiceChannelReady(st: VoiceV3State): Promise<void> {
		if (st.announcing) return
		st.announcing = true
		try {
			const body = new TextEncoder().encode(JSON.stringify({
				type: 'voice_channel_ready_v3',
				callId: st.cfg.callId,
				voice: st.own.voice.relay.domain,
				voiceIp: st.own.voice.relay.ip_addr || '',
				voiceKey: utf8ToBase64(st.own.voice.relay.armoredPublicKey),
				video: st.own.video.relay.domain,
				videoIp: st.own.video.relay.ip_addr || '',
				videoKey: utf8ToBase64(st.own.video.relay.armoredPublicKey),
			}))
			const deadline = Date.now() + 10_000
			while (Date.now() < deadline && st === this.voiceV3 && !st.stopped) {
				const target = st.peer.voice
				if (target.relay) {
					const literal = await sealVoiceChunk({
						sessionKey: target.key,
						locator: target.locator,
						writeKey: target.wk,
						kind: VOICE_KIND_CONTROL,
						seq: 0,
						captureMs: Date.now(),
						data: body,
					})
					const inner = await encryptVoiceChunkLiteral(literal, target.relay.armoredPublicKey)
					const result = await this.postVoiceChunk(inner, new Set([target.relay.domain, ...st.avoidDomains]))
					if (result.ok) {
						st.relaysAnnounced = true
						this.emit.log('info', 'voice v3 channel ready sent')
						return
					}
					if (result.error !== 'target_voice_session_not_found' && result.error !== 'network' && result.error !== 'no_entry') {
						this.emit.log('warn', `voice v3 channel ready refused ${result.error ?? ''}`)
						return
					}
				}
				await new Promise((done) => setTimeout(done, 300))
			}
			this.emit.log('warn', 'voice v3 channel ready not delivered')
		} catch (ex) {
			this.emit.log('warn', `voice v3 channel ready error: ${(ex as Error)?.message ?? String(ex)}`)
		} finally {
			st.announcing = false
		}
	}

	private abortVoiceV3(st: VoiceV3State): void {
		st.stopped = true
		for (const which of ['voice', 'video'] as const) {
			const own = st.own[which]
			own.controller?.abort('voice_stop')
			own.controller = null
			own.ready = false
			if (own.reopenTimer) clearTimeout(own.reopenTimer)
			own.reopenTimer = null
		}
	}

	/** `voice_unlisten` for one own channel, to its relay. */
	private async unlistenVoiceV3Channel(st: VoiceV3State, which: 'voice' | 'video'): Promise<boolean> {
		const own = st.own[which]
		try {
			const inner = await encryptOpaqueVoiceCommand({
				command: 'voice_unlisten',
				sessionId: own.sid,
				timestamp: Math.floor(Date.now() / 1000),
			}, own.relay.armoredPublicKey)
			const result = await this.postVoiceCommandForJson(inner, new Set([own.relay.domain, ...st.avoidDomains]))
			return result !== null
		} catch {
			return false
		}
	}

	/** Close the call's SSEs but keep its channels, so a later listen reopens them. */
	private parkVoiceV3(): void {
		const st = this.voiceV3
		if (!st) return
		this.abortVoiceV3(st)
		this.voiceV3 = null
		this.voiceV3Retained = st
	}

	async stopVoiceListen(sessionId: string): Promise<boolean> {
		const st = [this.voiceV3, this.voiceV3Retained].find((v) => v?.own.voice.sid === sessionId) ?? null
		if (!st) return true
		this.abortVoiceV3(st)
		if (this.voiceV3 === st) {
			this.voiceV3 = null
			this.voiceV3Retained = st
		}
		const done = await Promise.all([
			this.unlistenVoiceV3Channel(st, 'voice'),
			this.unlistenVoiceV3Channel(st, 'video'),
		])
		return done.every(Boolean)
	}

}

/** JSON control frame inside a decrypted voice payload, or null for media. */
function parseVoiceControl(plain: Uint8Array): Record<string, unknown> | null {
	if (!plain.length || plain[0] !== 0x7b) return null
	try {
		const obj = JSON.parse(new TextDecoder().decode(plain)) as unknown
		return obj && typeof obj === 'object' && typeof (obj as { type?: unknown }).type === 'string'
			? obj as Record<string, unknown>
			: null
	} catch {
		return null
	}
}
