# 08. Testing and release

## Device QA pitfalls

### Lesson: development-signed iOS builds never receive real VoIP pushes **[Confirmed]**

- **Root cause**: a development-signed build registers with the APNs sandbox
  (`aps-environment=development`), while the server sends VoIP pushes to
  production. Calls never ring.
- **Rule**: test real calls with an ad-hoc or TestFlight (release-signed) build.
  After switching between differently signed builds, open the app and let it
  reach chat once before testing calls, because the new VoIP token reaches the
  server only through the app.

### Lesson: QA builds need their own compile flag **[Confirmed]**

- **Rule**: release builds ignore debug deep links and debug hooks. Automation
  builds for test phones add a dedicated flag (for example a `BEAMIO_QA` or
  `DEBUG` compilation condition on the ad-hoc build) and are never installed on a
  personal phone. See "QA switches never ship" below.

### Lesson: screenshots black out the camera **[Confirmed]**

- **Rule**: camera previews are always black in device screenshots taken by
  developer tools. Do not conclude "camera broken" from a screenshot; ask
  someone looking at the phone, or read the video statistics in the log. A camera
  that is black in the system Camera app too is a real fault (once caused by
  creating the capture session in the background at answer); reboot the phone
  before each camera test.

### Lesson: never push an older web app onto a phone **[Confirmed]**

- **Symptom**: after pushing an older PWA bundle to a test phone, the app showed
  "Wallet storage is unavailable" and crashed.
- **Root cause**: the older bundle cannot read wallet storage written by a newer
  one.
- **Rule**: only push a bundle at least as new as the last one that ran on that
  phone. To keep over-the-air updates from replacing a test bundle, give its
  local update manifest a version above the server's.

### Lesson: the test harness has its own cost **[Confirmed]**

- **Rule**: UI automation snapshots the whole accessibility tree to find or check
  an element, which takes 1–5 s on a phone with a large WebView. Never use
  harness time stamps as latency; use the app's own trail (next section). Tap by
  coordinates resolved before the clock starts. Expect occasional automation
  failures unrelated to the app (automation mode timeouts, trust prompts, a
  scrolled list hiding a button, a password bar intercepting Return).

### Lesson: a log that just stops is usually a kill **[Confirmed]**

- **Rule**: when an app log ends abruptly, list the device's crash reports before
  assuming a hang. One such case was an iOS scene-update watchdog kill
  (8BADF00D) while the phone locked during a dial with the chat keyboard open.
  Clear typed text and close the keyboard before lock tests.

### Lesson: name the device and the call before reading a log **[Rule]**

- **Rule**: with several phones and calls in one session, first confirm which
  device the action was on, then match each finding to a call ID and the dial
  time in the `[CallTiming]` trail. A user's "it hung up when I came back" was in
  fact a page timer that fired 2 s before the app returned to the screen; only
  the millisecond timeline showed the order. Note each device's clock offset.

### Lesson: record call tests with an external tool **[Confirmed on Samsung]**

- **Rule**: a phone's built-in screen recorder may be stopped by the system when a
  call starts (Samsung, with a Telecom call). Record over USB from a computer
  instead (see the Android tooling notes). For iOS lock-screen tests, see the
  Lock to End Call lesson in `platform-ios.md`.

### Lesson: shared test phones need a booking log **[Rule]**

- **Rule**: when several people or sessions share test phones, keep one booking
  log: who holds which phone, which build and web bundle are installed, and when
  it was released. Record every install. Test results without the installed
  build are not usable.

## Measuring latency with `[CallTiming]`

- **Rule**: every client writes a timing trail keyed by a dial ID:
  `[CallTiming] <dialId> <stage> t=<ms> +<ms since tap>`. The page publishes its
  stages through the native log bridge (production page builds strip
  `console`); iOS writes a file only in QA builds; Android logs under a fixed
  tag. Compare stages from the same dial ID, for example `tap` →
  `native:screen-onAppear`, or answer → accept sent → first uplink accepted →
  first audio heard.
- **Cross-device times** have clock skew; prefer intervals measured on one device,
  and state which device's clock a number uses.
- **Reference numbers** (one test pair, for regression comparison only):
  tap → native call screen 255–520 ms; callee answer → accept sent about 1.9 s;
  callee hears caller about 2.7 s; caller hang-up → callee ends below 1 s;
  ringing receipt median about 1.8 s.

## Check mailboxes before and after every test

### Lesson: results taken after a mailbox moved are invalid **[Confirmed]**

- **Symptom**: a whole regression round on one phone failed with "plain frames
  dropped", and the cause was not in the build under test: the test account's
  mailbox had moved to an old node mid-session (see
  [06-mailbox-drift-and-route-registration.md](06-mailbox-drift-and-route-registration.md)).
- **Rule**: before each test item, and after every force stop, cold start or
  unlock, read each test account's mailbox from chain with a read-only script.
  If any moved, stop, report, and do not record conclusions from the drifted
  state. In logs, look for the live and chain route keys and for any
  "registering current key" line.

## QA switches never ship

### Lesson: verify the release artifact, not the source **[Confirmed]**

- **Symptom**: several QA-only helpers (log files, a relay allow-list file, a
  "legacy video" toggle, a breadcrumb file) were found reading or writing files
  in release builds, because one function in a chain lacked the QA guard.
- **Rule**:
  - Every QA log file, allow-list or toggle sits behind a compile-time guard
    (`#if DEBUG || BEAMIO_QA` on iOS) or a runtime check that the build is
    debuggable (Android). Prefer deleting obsolete QA modes over guarding them.
  - After archiving a release build, search the binary and debug symbols for
    each QA file name and helper name; the count must be zero (a format string
    in a plain system log line is acceptable).
  - Confirm the release build has no QA compile flag and that the Android release
    is not debuggable.
  - Smoke-test receivers and debug-only manifest entries live in the debug
    source set only.
- **Verify**: the artifact search above, recorded with the build number.

## Release order for hard cuts

### Lesson: with no compatibility, both directions break **[Confirmed]**

- **Situation**: a node release that rejects old commands and a client release
  that rejects old frames cannot go out "safely one after the other". Old clients
  on new nodes cannot listen or call; new clients on old mailboxes drop
  everything.
- **Rules learned**:
  - Shorten the gap: test everything on canary nodes first, build and sign all
    client packages, then deploy nodes, publish the web app and release the
    packages in one window. Store review time is a gap you must accept or plan
    around; it was accepted that iOS users lose service until review passes.
  - When a server change only **adds** a requirement that new clients already
    meet (for example a signature the old server ignores), ship clients first,
    then the server. See the `regiestChatRoute` lesson in file 06.
  - Canary nodes must not be any real user's mailbox. Before using a node as a
    canary or relay, check read-only that no non-test wallet listened on it in
    the last 24 hours and that it has no active voice sessions.
  - Bump native SDK tags and shell pins in the same release as the wire change,
    and update the shared test vectors in all three SDKs together.
  - Keep a rollback path for nodes (previous revision, restart) and know it
    before you deploy.

## After a fleet deploy, verify each node's build output

### Lesson: a matching revision does not prove new code is running **[Confirmed]**

- **Symptom**: after a fleet deploy, every node reported the right git revision
  and an active service, yet about one in nine nodes still ran output built two
  weeks earlier.
- **Root cause**: on those nodes the start sequence did not pull and rebuild; only
  the checkout moved.
- **Rule**: for every deploy, pick strings that exist only in the new build (for
  example new function names) and strings that must be gone, and check them in
  the built output on every node. Rebuild any node that fails. Report the count
  that passed, not "deployed".
