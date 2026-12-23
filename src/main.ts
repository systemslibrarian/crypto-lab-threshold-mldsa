import './style.css';

import { distributedKeyGen, verifyKeyShares, type ThresholdKeyPair } from './dkg';
import { bytesToHex, encodeText } from './mldsa-primitives';
import {
  comparisonBenchmark,
  malformedPartyResponseAborts,
  singlePartyAttemptFails,
  thresholdSign,
  type WalkthroughStep,
} from './threshold-sign';
import {
  TOY_Q as TRACE_Q,
  TOY_Z_BOUND as TRACE_Z_BOUND,
  computeRound,
  computeUntilAccepted,
  type RoundTrace,
} from './trace';
import {
  TOY_ETA,
  TOY_GAMMA1,
  TOY_K,
  TOY_N,
  TOY_PER_PARTY_BOUND,
  TOY_Q,
  TOY_TAU,
  toyDkg,
  toyThresholdSign,
  type ToySetup,
  type ToySignOutcome,
  type ToyTamper,
} from './toy-threshold';

type StatusTone = 'idle' | 'working' | 'success' | 'warning' | 'danger';

const app = document.querySelector<HTMLDivElement>('#app');

if (!app) {
  throw new Error('App container was not found.');
}

app.innerHTML = `
  <a class="skip-link" href="#live-demo">Skip to live demo</a>
  <div class="shell">
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">Threshold ML-DSA</h1>
        <p class="cl-hero-sub">FIPS 204 · Lattice threshold signing</p>
        <p class="cl-hero-desc">Split an ML-DSA-65 signing key across a server and a phone, then watch both parties jointly produce one signature that verifies under the standard FIPS 204 verifier.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Quantum computers already exist. Even a fault-tolerant one may be too small or slow for Q-Day, when it could forge signatures for deployed keys such as RSA. ML-DSA runs on ordinary computers and aims to resist such forgeries. Sharing signing authority addresses a separate risk. But ML-DSA's Fiat–Shamir-with-aborts and non-linear rounding make it far harder to split than classical Schnorr or BLS.</p>
      </aside>
    </header>

    <section class="notice-row" aria-label="Protocol status">
      <div id="status-banner" class="status-banner tone-idle" role="status" aria-live="polite" aria-atomic="true">Initializing the two-party ML-DSA-65 demo…</div>
    </section>

    <nav class="guided-path panel" aria-label="Suggested learning path">
      <span class="guided-path-label">START HERE — a 5-stop path</span>
      <ol class="guided-path-steps">
        <li><a href="#stop-sharing"><span class="guided-num">1</span> Hold the one real idea: additive sharing</a></li>
        <li><a href="#stop-hard"><span class="guided-num">2</span> See why it's hard: aborts &amp; restarts</a></li>
        <li><a href="#stop-walk"><span class="guided-num">3</span> Walk one round, value by value</a></li>
        <li><a href="#stop-ideal"><span class="guided-num">4</span> Run the ideal: never combine the key</a></li>
        <li><a href="#stop-live"><span class="guided-num">5</span> Sign live — and read both verdicts</a></li>
      </ol>
      <p class="small-note guided-path-note">New here? Follow 1→5 in order. Each stop builds the intuition for the next; the research table and benchmark are optional depth once you've walked the path.</p>
    </nav>

    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#exhibit-1"><span class="exhibit-strip-num" aria-hidden="true">01</span> Why threshold ML-DSA is hard</a></li>
        <li><a class="exhibit-strip-item" href="#stop-walk"><span class="exhibit-strip-num" aria-hidden="true">02</span> Walk a signing round, one step at a time</a></li>
        <li><a class="exhibit-strip-item" href="#live-demo"><span class="exhibit-strip-num" aria-hidden="true">03</span> Live two-party signing</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-4"><span class="exhibit-strip-num" aria-hidden="true">04</span> Published threshold ML-DSA landscape</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-5"><span class="exhibit-strip-num" aria-hidden="true">05</span> Why it matters</a></li>
      </ol>
    </nav>

    <section class="protocol-stage panel" aria-label="Two-party signing stage">
      <div class="party-panel server-panel">
        <div class="party-head">
          <h2>SERVER</h2>
          <span class="dot server-dot"></span>
        </div>
        <p>Holds additive shares of s₁, s₂, t₀ and half of the real signing key bytes.</p>
        <div id="server-share-box" class="masked-box">Waiting for distributed key generation…</div>
      </div>

      <div class="shared-lane" role="group" aria-label="Shared communication channel">
        <div class="lane-label">Shared channel</div>
        <div class="arrow arrow-right">ρ, w, challenge, hints</div>
        <div class="joint-artifact">
          <div class="joint-title">Joint artifact</div>
          <div id="joint-artifact-text">No signature yet</div>
        </div>
        <div class="arrow arrow-left">z shares, accept/restart</div>
      </div>

      <div class="party-panel phone-panel">
        <div class="party-head">
          <h2>PHONE</h2>
          <span id="phone-indicator" class="dot phone-dot"></span>
        </div>
        <p>Must participate for 2-of-2 signing. Disabling the phone blocks the protocol.</p>
        <div id="phone-share-box" class="masked-box">Waiting for distributed key generation…</div>
      </div>
    </section>

    <section id="stop-sharing" class="panel share-demo-panel" aria-labelledby="share-demo-heading">
      <p class="stop-badge"><span class="stop-badge-num">1</span> Start here</p>
      <h3 id="share-demo-heading">The one real idea you can hold: additive secret sharing</h3>
      <p class="small-note">
        This is the primitive the whole scheme rests on, and it is <strong>genuinely real here</strong> —
        not illustrative. The real ML-DSA-65 secret key is stored as two byte arrays. For each key byte,
        <code>server + phone (mod 256) = the real key byte</code>. Each share on its own is uniform random
        and reveals nothing. Below is one live byte pair from the actual split key. Click combine to sum them.
      </p>
      <div class="share-combine" aria-live="polite">
        <div class="share-cell share-cell-server">
          <span class="share-cell-label">SERVER share byte</span>
          <strong id="share-server-byte" class="share-byte">—</strong>
        </div>
        <span class="share-op" aria-hidden="true">+</span>
        <div class="share-cell share-cell-phone">
          <span class="share-cell-label">PHONE share byte</span>
          <strong id="share-phone-byte" class="share-byte">—</strong>
        </div>
        <span class="share-op" aria-hidden="true">= (mod 256)</span>
        <div class="share-cell share-cell-result">
          <span class="share-cell-label">Real key byte</span>
          <strong id="share-result-byte" class="share-byte">?</strong>
        </div>
      </div>
      <div class="button-row">
        <button id="share-combine-btn" class="secondary-button" type="button" aria-controls="share-result-byte">Combine shares (sum mod 256)</button>
        <button id="share-reroll-btn" class="secondary-button" type="button" aria-controls="share-server-byte">Show a different byte</button>
      </div>
      <p id="share-combine-note" class="small-note share-combine-note">Each share is uniform on 0–255, so neither byte alone tells you anything. Only their sum mod 256 recovers the secret byte.</p>
    </section>

    <section class="panel reality-panel" aria-labelledby="reality-heading">
      <h3 id="reality-heading">What's real, and what's simulated</h3>
      <p class="small-note">
        <strong>Educational only.</strong> Honesty matters more than spectacle in a crypto demo.
        Here is exactly where the genuine cryptography stops and the teaching simulation begins.
      </p>
      <div class="reality-grid">
        <div class="reality-card reality-real">
          <div class="reality-tag">Real — standard FIPS 204</div>
          <ul>
            <li>Key generation, signing, and verification all use <code>@noble/post-quantum</code>'s ML-DSA-65.</li>
            <li>The public key and every emitted signature are genuine and verify under the unmodified standard verifier.</li>
            <li>All randomness comes from the Web Crypto CSPRNG — never <code>Math.random</code>.</li>
            <li>Additive secret sharing is real: each share alone is uniform and reveals nothing.</li>
          </ul>
        </div>
        <div class="reality-card reality-sim">
          <div class="reality-tag">Simulated — for teaching</div>
          <ul>
            <li>In the <strong>ML-DSA-65</strong> path, the round-by-round nonce, w₁, challenge, and z exchanges are <strong>choreography</strong>: they illustrate protocol shape but do not produce the signature. Each step is labelled real or illustrative.</li>
            <li>That path reports no "bytes exchanged" figure, because it runs no MPC and inventing traffic would be a fabricated measurement.</li>
            <li><strong>To emit a standard FIPS 204 signature, the demo combines the two additive byte shares into the full secret key in one place</strong> — so that path does <em>not</em> achieve key-non-reconstruction. A production threshold scheme never does this.</li>
          </ul>
        </div>
        <div class="reality-card reality-real">
          <div class="reality-tag">Real — but at toy parameters</div>
          <ul>
            <li>The <strong>never-combine</strong> path below is a genuine executed two-party protocol on a small module lattice: real nonces, real commitments, a real SHAKE256 Fiat–Shamir challenge, real per-party rejection sampling with real aborts, and a verifier written here that really recomputes A·z − c·t.</li>
            <li>The full secret <code>s = s^S + s^P</code> is never assembled in it — each share lives in a closure neither the other party nor the page can read.</li>
            <li>Its parameters (n = 64, k = l = 2) carry <strong>no security</strong>, and its signatures are <strong>not FIPS 204</strong> — no standard verifier accepts them. Combining standard parameters with non-reconstructing distributed signing is a limitation of this demo, not an unresolved property of all threshold ML-DSA research. Published constructions achieve both under their stated assumptions.</li>
          </ul>
        </div>
      </div>
      <p class="small-note">
        In short: in the ML-DSA-65 path the math is real and the output is a valid FIPS 204
        signature, but the <em>distributed-trust</em> property is illustrated rather than enforced.
        In the toy path the distributed-trust property is genuinely enforced and executed, but the
        parameters are too small to secure anything and the signature needs its own verifier.
        This lab does not combine those properties; the published research landscape below includes schemes that do.
      </p>

      <div id="stop-ideal" class="contrast-experiment">
        <p class="stop-badge"><span class="stop-badge-num">4</span> The ideal path</p>
        <h4 id="contrast-heading">Feel the difference: escrow vs. a real threshold scheme you can run</h4>
        <p class="small-note">
          Two different trades, side by side. <strong>This build</strong> keeps real ML-DSA-65
          parameters and a standard-verifiable signature, and pays for it by combining the key.
          <strong>Real threshold</strong> keeps the key split — genuinely, in code you can read —
          and pays for it with toy parameters and its own verifier. Toggle to compare, then run the
          never-combine protocol for real and try to break it.
        </p>
        <div class="button-row" role="group" aria-labelledby="contrast-heading">
          <button id="contrast-escrow" class="secondary-button" type="button" aria-pressed="true" aria-controls="contrast-view">This build: combine then sign (escrow)</button>
          <button id="contrast-ideal" class="secondary-button" type="button" aria-pressed="false" aria-controls="contrast-view">Real threshold: never combine</button>
        </div>
        <div id="contrast-view" class="contrast-view" aria-live="polite"></div>
      </div>
    </section>

    <section class="exhibits-grid">
      <article id="exhibit-1" class="panel exhibit">
        <h3>Exhibit 1 — Why threshold ML-DSA is hard</h3>
        <div class="comparison-stack">
          <div class="mini-card bls-card">
            <strong>Threshold BLS</strong>
            <p>Linear group law. Partial signatures combine directly with Lagrange interpolation.</p>
          </div>
          <div class="mini-card schnorr-card">
            <strong>Threshold Schnorr</strong>
            <p>Mostly linear: each party contributes a nonce share and a response share.</p>
          </div>
          <div class="mini-card mldsa-card">
            <strong>Threshold ML-DSA</strong>
            <ul>
              <li>Fiat–Shamir with aborts means full restarts on rejection.</li>
              <li>HighBits, LowBits, and MakeHint are non-linear MPC steps.</li>
              <li>Secure norm checks must happen before revealing too much.</li>
            </ul>
          </div>
        </div>

        <div id="stop-hard" class="aborts-demo">
          <p class="stop-badge"><span class="stop-badge-num">2</span> Why it's hard</p>
          <h4 id="aborts-heading">Why aborts make it expensive</h4>
          <p class="small-note">
            A single-signer ML-DSA just retries a rejected round by itself. In a <em>threshold</em> scheme
            every rejection makes <strong>all</strong> parties throw away their work and restart together
            with fresh randomness — a fully coordinated do-over. Press sign and watch the restart counter.
          </p>
          <button id="aborts-run" class="secondary-button" type="button" aria-controls="aborts-view">Sign until accepted (may take restarts)</button>
          <div id="aborts-view" class="aborts-view" role="region" aria-label="Rejection restart trace" aria-live="polite">
            <p class="small-note">No round run yet. Because each round is fresh randomness, some are rejected by the norm check.</p>
          </div>
        </div>
      </article>

      <article id="stop-walk" class="panel exhibit trace-exhibit">
        <p class="stop-badge"><span class="stop-badge-num">3</span> Walk a round</p>
        <h3>Exhibit 2 — Walk a signing round, one step at a time</h3>
        <p class="small-note">
          <strong>Illustrative choreography</strong> — this shows the <em>shape</em> of a real two-party
          lattice signing round. The tiny numbers below are computed live with genuine modular /
          additive-sharing math on toy 3-coefficient polynomials (mod ${TRACE_Q}), so you can watch the
          actual values flow between the two parties. It does <em>not</em> produce the signature the live
          demo emits — that still comes from the honest combine-then-sign path. Simplified numbers, real math.
        </p>
        <p class="small-note caveat-note" role="note">
          <strong>Honest caveat about this trace:</strong> to keep the numbers legible it abstracts two
          things a real ML-DSA round does. The commitment is modelled as <code>w = y^S + y^P</code> rather
          than <code>w = A·y</code> (the public matrix A is elided), and the challenge is applied as a
          single scalar <code>c[0]</code> instead of a full sparse polynomial. So the trace faithfully shows
          the <em>structure</em> — masked exchange, rounding, rejection — but not the full matrix/polynomial
          algebra. Everything else (the additive sharing and modular arithmetic) is computed for real.
        </p>
        <div class="button-row trace-controls">
          <button id="trace-next" class="primary-button" type="button" aria-controls="trace-stage">Reveal round 1: sample nonces</button>
          <button id="trace-reset" class="secondary-button" type="button" aria-controls="trace-stage">Fresh randomness (restart)</button>
        </div>
        <div id="trace-stage" class="trace-stage" tabindex="0" role="region" aria-label="Round-by-round signing trace" aria-live="polite">
          <div class="trace-lanes" aria-hidden="false">
            <div class="trace-lane trace-lane-server">
              <span class="trace-lane-head">SERVER</span>
              <div id="trace-lane-server-slots" class="trace-lane-slots"></div>
            </div>
            <div class="trace-lane trace-lane-channel">
              <span class="trace-lane-head">SHARED CHANNEL</span>
              <div id="trace-lane-channel-slots" class="trace-lane-slots trace-channel-slots"></div>
            </div>
            <div class="trace-lane trace-lane-phone">
              <span class="trace-lane-head">PHONE</span>
              <div id="trace-lane-phone-slots" class="trace-lane-slots"></div>
            </div>
          </div>
          <div id="trace-flight-layer" class="trace-flight-layer" aria-hidden="true"></div>
          <div id="trace-narration" class="trace-narration">
            <p class="small-note trace-placeholder">Press <strong>Reveal round 1</strong> to begin. Each press advances one step; value chips physically travel from the SERVER and PHONE lanes into the shared channel as the arithmetic lands.</p>
          </div>
        </div>
        <details class="glossary">
          <summary>Glossary — what these terms mean (and why the step exists)</summary>
          <dl class="glossary-list">
            <dt>Nonce share (y^S, y^P)</dt>
            <dd>A one-time random value each party samples. Masks the secret so the response leaks nothing. <em>Why:</em> without a fresh nonce, two signatures would expose the key.</dd>
            <dt>Commitment w = A·y</dt>
            <dd>A public "photo" of the combined nonce. <em>Why:</em> it binds the parties to their nonces before the challenge is chosen.</dd>
            <dt>High bits w₁ (HighBits)</dt>
            <dd>Only the top bits of w — the low bits are dropped as noise. <em>Why:</em> ML-DSA rounds w to shrink signatures; this rounding is <strong>non-linear</strong>, which is exactly what makes it hard to split.</dd>
            <dt>Fiat–Shamir challenge c</dt>
            <dd>A small pseudo-random polynomial derived by hashing w₁ and the message. <em>Why:</em> it replaces an interactive verifier with a hash, turning identification into a signature.</dd>
            <dt>Response z = y + c·s₁</dt>
            <dd>Each party's masked reply. The nonce hides the secret term c·s₁. <em>Why:</em> z is what the verifier checks, without ever seeing s₁.</dd>
            <dt>Infinity-norm bound (‖z‖∞ &lt; γ₁ − β)</dt>
            <dd>The largest coefficient of z must stay small. β = τ·η is the bound on c·s₁, and FIPS 204 Algorithm 7 (line 23) rejects unless ‖z‖∞ &lt; γ₁ − β — β is the margin subtracted from the nonce bound, not the bound itself. <em>Why:</em> if z is too big it leaks information about s₁, so the round is rejected.</dd>
            <dt>Rejection / abort</dt>
            <dd>When the norm check fails, the whole round is thrown away and restarted with fresh randomness. <em>Why:</em> this "Fiat–Shamir with aborts" is the core reason threshold ML-DSA is harder than Schnorr — every abort is a coordinated restart.</dd>
            <dt>Secure comparison</dt>
            <dd>An MPC protocol that checks ‖z‖∞ &lt; γ₁ − β <em>without</em> revealing z. <em>Why:</em> the parties must decide accept/reject before publishing z, but must not leak it if rejected.</dd>
          </dl>
        </details>
      </article>

      <article id="live-demo" class="panel exhibit live-exhibit" tabindex="-1">
        <span id="stop-live" class="stop-anchor" aria-hidden="true"></span>
        <p class="stop-badge"><span class="stop-badge-num">5</span> Sign live</p>
        <h3>Exhibit 3 — Live two-party signing</h3>
        <label class="field-label" for="message-input">Message</label>
        <p id="message-help" class="small-note">Enter the message both parties will jointly authorize with ML-DSA-65.</p>
        <textarea id="message-input" rows="3" aria-describedby="message-help">Transfer $1000 to Alice</textarea>
        <div class="button-row">
          <button id="sign-button" class="primary-button" type="button" aria-controls="protocol-log sign-stats">Start threshold signing</button>
          <button id="phone-toggle" class="secondary-button" type="button" aria-controls="protocol-log" aria-pressed="false">Disable phone</button>
          <button id="benchmark-button" class="secondary-button" type="button" aria-controls="protocol-log sign-stats">Run quick benchmark</button>
        </div>
        <div id="sign-stats" class="stats-grid">
          <div class="stat-card"><span>Scenario</span><strong>2-of-2 custody</strong></div>
          <div class="stat-card"><span>Signature</span><strong>—</strong></div>
          <div class="stat-card"><span>Sign time</span><strong>—</strong></div>
          <div class="stat-card"><span>Verifier</span><strong>—</strong></div>
        </div>
        <div id="sign-verdict" class="verdict-grid" aria-live="polite">
          <div class="verdict-card verdict-idle" id="verdict-sig">
            <span class="verdict-icon" aria-hidden="true">•</span>
            <span class="verdict-body"><span class="verdict-label">Signature valid</span><span class="verdict-state">awaiting run</span></span>
          </div>
          <div class="verdict-card verdict-idle" id="verdict-trust">
            <span class="verdict-icon" aria-hidden="true">•</span>
            <span class="verdict-body"><span class="verdict-label">Distributed-trust enforced</span><span class="verdict-state">awaiting run</span></span>
          </div>
        </div>
        <p id="verdict-bridge" class="small-note verdict-bridge">Both cards describe the <strong>same run</strong>: run it and see for yourself. You stopped either party from signing alone (custody, green) — but to actually make the signature, one machine briefly held the whole reconstructed key (no key-non-reconstruction, red). Custody and distributed-trust are two different properties; this build earns the first, not the second.</p>
        <div id="protocol-log" class="log-panel" role="log" tabindex="0" aria-live="polite" aria-relevant="additions text">Awaiting the first signing run…</div>
      </article>

      <article id="exhibit-4" class="panel exhibit">
        <h3>Exhibit 4 — Published threshold ML-DSA landscape</h3>
        <div class="table-wrap" role="region" tabindex="0" aria-label="Published threshold ML-DSA landscape, scrollable table">
          <table>
            <caption class="sr-only">Comparison of threshold ML-DSA research schemes and their properties.</caption>
            <thead>
              <tr>
                <th scope="col">Scheme</th>
                <th scope="col">Parties</th>
                <th scope="col">Security</th>
                <th scope="col">Rounds</th>
                <th scope="col">Std compat</th>
              </tr>
            </thead>
            <tbody>
              <tr><td>Trilithium (2025/675)</td><td>2 + CRP <sup>&sect;</sup></td><td>UC, malicious</td><td>14 <sup>&para;</sup></td><td>Yes</td></tr>
              <tr><td>Quorus (2025/1163)</td><td>Any t-of-n (honest majority)</td><td>UC, malicious (abort)</td><td>16–29 online <sup>&para;</sup></td><td>Yes</td></tr>
              <tr><td>TOPCOAT (2024)</td><td>2</td><td>sim. malicious</td><td>3</td><td>No <sup>&dagger;</sup></td></tr>
              <tr><td>Hermine (2026/419)</td><td>Any t-of-n, N ≤ 64</td><td>Identifiable aborts + proactive</td><td>2 (partially non-interactive)</td><td>No <sup>&Dagger;</sup></td></tr>
              <tr><td>THED (2026/638)</td><td>Any t-of-n</td><td>FHE-based, passive</td><td>2</td><td>Claimed; reference Dilithium tested (<a href="#thed-compatibility">evidence</a>)</td></tr>
              <tr><td><a href="https://www.usenix.org/conference/usenixsecurity26/presentation/celi">Mithril / Efficient Threshold ML-DSA (USENIX Security 2026)</a></td><td>Up to 6 evaluated</td><td>Dishonest majority (authors’ model)</td><td>Not summarized here</td><td>Yes — ML-DSA verifier</td></tr>
              <tr><td>Threshold Raccoon</td><td>t-of-n, N ≤ 1024</td><td>Standard lattice</td><td>3</td><td>No</td></tr>
            </tbody>
          </table>
        </div>
        <p class="small-note">
          Mithril was published at USENIX Security in August 2026 with a Go implementation; its
          <a href="https://csrc.nist.gov/presentations/2026/mpts2026-3b7">28 January 2026 author presentation hosted by NIST</a>
          describes DKG, a posteriori sharing preserving the public key, and dishonest-majority security.
          These are attributed research claims and evaluated party bounds, not an audit of this browser composition.
          <a href="https://csrc.nist.gov/pubs/ir/8214/c/final">NIST IR 8214C (20 January 2026)</a>
          is a final call for submissions, not standardization of a threshold ML-DSA construction. This lab models the signing-side protocol only.
          Every figure above is taken from the cited paper. Where a paper does not state a number, the cell says so rather
          than estimating one.
        </p>
        <p class="small-note" id="thed-compatibility">
          <strong>THED evidence:</strong> <a href="https://eprint.iacr.org/2026/638" target="_blank" rel="noreferrer">THED's authors</a>
          claim verification interchangeability with Dilithium/ML-DSA. Their NIST level-2 proof of concept
          reports that produced signatures pass reference Dilithium verification (§5.3, p.12).
          The recalled base specification cites Dilithium v3.1 (Appendix A.5, p.16), but the experimental
          passage does not pin the tested verifier revision. Final FIPS 204 interoperability across ML-DSA
          parameter sets and message/context handling is not established by those tests. This is an evidence
          limit, not a finding of incompatibility; this lab does not implement THED.
        </p>
        <p class="small-note" id="fault-replay-research">
          <strong>Fault-replay research — 21 October 2026:</strong>
          <a href="https://eprint.iacr.org/2026/2566" target="_blank" rel="noreferrer">Meng, ePrint 2026/2566</a>
          is a preprint reporting Mithril implementation experiments with forced cross-session sample replay
          (for example, RNG state rollback) and coordinator-visible per-party responses. Under these conditions,
          a participant's share can be recovered while individual signatures still verify; faulting enough
          participants can expose the threshold key. Malicious-participant security does not by itself cover
          this fault model. Results for other schemes use different evidence levels, not a blanket break of
          threshold signatures. Neither this lab's reconstructed-key FIPS path nor its never-combine toy path
          implements Mithril or reproduces this attack.
        </p>
        <p class="small-note">
          <sup>&sect;</sup> Trilithium is two <em>signers</em> — a server and a phone — but its architecture also requires a
          Correlated Randomness Provider as a third entity. The paper's own concluding remarks call it "a three-party (Phone,
          Server, and CRP) protocol, providing security against a single malicious party." The CRP never runs an interactive
          signing round (its traffic is one-way and precomputable), but it is not optional, and the two-party server/phone
          framing this demo borrows omits it.
        </p>
        <p class="small-note">
          <sup>&para;</sup> Round counts are per signing <em>attempt</em>, so a rejected round multiplies them. Trilithium
          reports "3 rounds for key generation, 14 rounds for signing" (&sect;6). Quorus reports 29 online rounds
          (communication-optimised) or 16 (round-optimised) per SIGN invocation, and expects four to five invocations per
          signature. Earlier versions of this table gave Trilithium "5–8" and Quorus "6–10"; neither figure appears in
          either paper.
        </p>
        <p class="small-note">
          <sup>&dagger;</sup> TOPCOAT targets the pre-standard CRYSTALS-Dilithium submission, not FIPS 204 ML-DSA, and its
          paper states that "the verification algorithm in our scheme is different from the original Dilithium verification
          because we introduce additional components to the signature" — an extra hint component. Its ≈10 KB signatures are
          therefore not accepted by an unmodified FIPS 204 verifier; the paper makes no FIPS 204 compatibility claim.
          (Snetkov, Vakarjuk, Laud, <em>Discover Computing</em> 27(1):18, 2024, doi:10.1007/s10791-024-09449-2.)
        </p>
        <p class="small-note">
          <sup>&Dagger;</sup> Hermine outputs an ≈11 KB Raccoon signature, not an ML-DSA one, so it needs its own verifier.
          It supersedes the withdrawn ePrint 2025/871 ("Simple and Efficient Lattice Threshold Signatures with Identifiable
          Aborts"), which it extends to the two-round setting with proactive refresh, so older summaries giving that line a
          variable round count are stale.
        </p>
        <details class="glossary">
          <summary>Glossary — reading the security column</summary>
          <dl class="glossary-list">
            <dt>Parties / t-of-n</dt>
            <dd>How many key-holders exist (n) and how many must cooperate to sign (t). "2" means both of two must join; "t-of-n" means any t of n suffice.</dd>
            <dt>Rounds</dt>
            <dd>Back-and-forth messaging passes needed per signature. More rounds = more network latency and coordination cost.</dd>
            <dt>UC (Universally Composable)</dt>
            <dd>The strongest security proof style: the scheme stays secure even when run alongside arbitrary other protocols.</dd>
            <dt>Malicious security</dt>
            <dd>Safe even if some parties actively cheat (not just passively observe). Weaker "semi-honest" proofs assume everyone follows the rules.</dd>
            <dt>Identifiable aborts</dt>
            <dd>If the protocol fails, it can name <em>which</em> party misbehaved — so a cheater can be removed rather than just stalling everyone.</dd>
            <dt>FHE-based</dt>
            <dd>Uses Fully Homomorphic Encryption to compute on encrypted shares. Very flexible (any t-of-n) but currently expensive.</dd>
            <dt>Proactive security / refresh</dt>
            <dd>Key shares are periodically re-randomised, so an attacker must break into enough parties within a single epoch rather than accumulating shares over time.</dd>
            <dt>Std compat (standard-compatible)</dt>
            <dd>"Yes" means the output is a normal FIPS 204 signature the unmodified verifier accepts — no special verifier needed. "Claimed; reference Dilithium tested" distinguishes the authors’ compatibility claim from the narrower reported tests; see the THED note. "No" means the scheme either targets a different base signature or changes the verification algorithm, so relying parties would need new verifier code.</dd>
          </dl>
        </details>
      </article>

      <article id="exhibit-5" class="panel exhibit applications-exhibit">
        <h3>Exhibit 5 — Why it matters</h3>
        <ul class="app-list">
          <li><strong>Root CAs:</strong> no single HSM can forge a post-quantum root signature.</li>
          <li><strong>Blockchains:</strong> validators can require multiple nodes to authorize signatures.</li>
          <li><strong>Government and enterprise:</strong> t-of-n approval over high-value signing actions.</li>
          <li><strong>Emergency recovery:</strong> social recovery with designated approvers.</li>
          <li><strong>PrayerWarriors.Mobi:</strong> future multi-person authorization for recovery and attestations.</li>
        </ul>
        <div class="chip-row">
          <span class="chip">crypto-lab-dilithium-seal</span>
          <span class="chip">crypto-lab-dilithium-reject</span>
          <span class="chip">crypto-lab-frost-threshold</span>
          <span class="chip">crypto-lab-shamir-gate</span>
          <span class="chip">crypto-lab-mpc-arena</span>
        </div>
      </article>
    </section>

    <section class="panel anchors-panel" aria-labelledby="research-anchors-heading">
      <h3 id="research-anchors-heading">Research anchors</h3>
      <p>
        Trilithium: Dufka, Kravtšenko, Laud, Snetkov (ePrint 2025/675). Quorus: Bienstock, de Castro, Escudero, Polychroniadou, Takahashi (ePrint 2025/1163). TOPCOAT: Snetkov, Vakarjuk, Laud — 2024 two-party HighBits compression over pre-standard CRYSTALS-Dilithium (Discover Computing 27(1):18). Hermine: an efficient lattice-based FROST-like threshold signature — Borin, Celi, del Pino, Espitau, Katsumata, Niot, Prest, Takemure (ePrint 2026/419), superseding the withdrawn ePrint 2025/871. Unmasking TRaccoon: del Pino, Katsumata, Niot, Reichle, Takemure (ePrint 2025/849).
      </p>
    </section>
  </div>
`;

let keypair: ThresholdKeyPair | null = null;
let phoneEnabled = true;

const statusBanner = getElement<HTMLDivElement>('#status-banner');
const serverShareBox = getElement<HTMLDivElement>('#server-share-box');
const phoneShareBox = getElement<HTMLDivElement>('#phone-share-box');
const phoneIndicator = getElement<HTMLSpanElement>('#phone-indicator');
const jointArtifactText = getElement<HTMLDivElement>('#joint-artifact-text');
const protocolLog = getElement<HTMLDivElement>('#protocol-log');
const signStats = getElement<HTMLDivElement>('#sign-stats');
const messageInput = getElement<HTMLTextAreaElement>('#message-input');
const signButton = getElement<HTMLButtonElement>('#sign-button');
const phoneToggleButton = getElement<HTMLButtonElement>('#phone-toggle');
const benchmarkButton = getElement<HTMLButtonElement>('#benchmark-button');
const verdictSig = getElement<HTMLDivElement>('#verdict-sig');
const verdictTrust = getElement<HTMLDivElement>('#verdict-trust');
const traceStage = getElement<HTMLDivElement>('#trace-stage');
const traceNextButton = getElement<HTMLButtonElement>('#trace-next');
const traceResetButton = getElement<HTMLButtonElement>('#trace-reset');
const contrastEscrowButton = getElement<HTMLButtonElement>('#contrast-escrow');
const contrastIdealButton = getElement<HTMLButtonElement>('#contrast-ideal');
const contrastView = getElement<HTMLDivElement>('#contrast-view');
const abortsRunButton = getElement<HTMLButtonElement>('#aborts-run');
const abortsView = getElement<HTMLDivElement>('#aborts-view');
const shareServerByte = getElement<HTMLElement>('#share-server-byte');
const sharePhoneByte = getElement<HTMLElement>('#share-phone-byte');
const shareResultByte = getElement<HTMLElement>('#share-result-byte');
const shareCombineButton = getElement<HTMLButtonElement>('#share-combine-btn');
const shareRerollButton = getElement<HTMLButtonElement>('#share-reroll-btn');
const shareCombineNote = getElement<HTMLParagraphElement>('#share-combine-note');

function getElement<T extends Element>(selector: string): T {
  const element = document.querySelector<T>(selector);
  if (!element) {
    throw new Error(`Missing required element: ${selector}`);
  }
  return element;
}

function updatePhoneToggleButton(): void {
  phoneToggleButton.textContent = phoneEnabled ? 'Disable phone' : 'Enable phone';
  phoneToggleButton.setAttribute('aria-pressed', String(!phoneEnabled));
  phoneToggleButton.setAttribute(
    'aria-label',
    // Opens with the button's own words: axe 4.14 wants the accessible name to
    // contain the visible text (label-content-name-mismatch, WCAG 2.5.3), and
    // "Disable phone" is not a phrase in "Disable the phone party to ...".
    phoneEnabled
      ? 'Disable phone: the phone party, to test 2 of 2 enforcement'
      : 'Enable phone: the phone party, to restore 2 of 2 signing',
  );
}

function setBusyState(isBusy: boolean): void {
  signButton.disabled = isBusy;
  benchmarkButton.disabled = isBusy;
  phoneToggleButton.disabled = isBusy;
  messageInput.disabled = isBusy;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function setStatus(tone: StatusTone, message: string): void {
  statusBanner.className = `status-banner tone-${tone}`;
  statusBanner.textContent = message;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes} B`;
}

function formatTime(ms: number): string {
  return `${ms.toFixed(1)} ms`;
}

function maskedRow(label: string): string {
  // The block glyphs are decorative; screen readers get a real word instead of
  // a run of "black square" announcements.
  return `<div class="masked-row"><span>${label}</span><strong aria-hidden="true">████████</strong><span class="sr-only">value hidden</span></div>`;
}

function renderMaskedShares(currentKeypair: ThresholdKeyPair): void {
  const rows = `${maskedRow('s₁ share')}${maskedRow('s₂ share')}${maskedRow('t₀ share')}`;
  serverShareBox.innerHTML = `
    ${rows}
    <div class="masked-row"><span>Signing bytes</span><strong>${currentKeypair.serverShare.secretKeyShare.length} hidden bytes</strong></div>
  `;
  phoneShareBox.innerHTML = `
    ${rows}
    <div class="masked-row"><span>Signing bytes</span><strong>${currentKeypair.phoneShare.secretKeyShare.length} hidden bytes</strong></div>
  `;
}

function renderStats(entries: Array<{ label: string; value: string }>): void {
  signStats.innerHTML = entries
    .map((entry) => `<div class="stat-card"><span>${escapeHtml(entry.label)}</span><strong>${escapeHtml(entry.value)}</strong></div>`)
    .join('');
}

type VerdictTone = 'idle' | 'good' | 'bad';

// State via icon + text + color (never color alone), per the a11y rules.
const VERDICT_ICON: Record<VerdictTone, string> = { idle: '•', good: '✓', bad: '✕' };

function setVerdict(card: HTMLDivElement, tone: VerdictTone, label: string, state: string): void {
  card.className = `verdict-card verdict-${tone}`;
  const icon = card.querySelector<HTMLElement>('.verdict-icon');
  const labelEl = card.querySelector<HTMLElement>('.verdict-label');
  const stateEl = card.querySelector<HTMLElement>('.verdict-state');
  if (icon) icon.textContent = VERDICT_ICON[tone];
  if (labelEl) labelEl.textContent = label;
  if (stateEl) stateEl.textContent = state;
}

function resetVerdicts(): void {
  setVerdict(verdictSig, 'idle', 'Signature valid', 'awaiting run');
  setVerdict(verdictTrust, 'idle', 'Distributed-trust enforced', 'awaiting run');
}

function renderSteps(steps: WalkthroughStep[]): void {
  protocolLog.innerHTML = steps
    .map((step) => `
      <div class="log-row log-${step.kind === 'real' ? 'ok' : 'reject'}">
        <div class="log-top">
          <strong>Step ${step.stepNumber}</strong>
          <span>${step.kind === 'real' ? 'Real cryptography' : 'Illustrative (protocol shape)'}</span>
        </div>
        <div>${escapeHtml(step.description)}</div>
        <div class="log-actions">
          <span>Server: ${escapeHtml(step.serverAction)}</span>
          <span>Phone: ${escapeHtml(step.phoneAction)}</span>
        </div>
      </div>
    `)
    .join('');
}

async function ensureKeypair(): Promise<ThresholdKeyPair> {
  if (keypair) {
    return keypair;
  }

  const dkgLogs: string[] = [];
  keypair = await distributedKeyGen((round, description, artifactBytes) => {
    // Label the figure as an ARTIFACT SIZE, not wire traffic. This build runs no
    // MPC, so it has no "bytes exchanged" to report and must not imply it does.
    const size = artifactBytes === null ? '' : ` (artifact: ${formatBytes(artifactBytes)})`;
    dkgLogs.push(`Step ${round}: ${description}${size}`);
  });
  renderMaskedShares(keypair);
  renderShareDemo();
  // The escrow contrast panel shows real split-key bytes; re-render now that they
  // exist. Skipped in `ideal` mode so a running animation is not torn down.
  if (contrastMode === 'escrow') {
    renderContrast();
  }

  const check = await verifyKeyShares(keypair);
  protocolLog.innerHTML = dkgLogs.map((entry) => `<div class="log-row"><div>${escapeHtml(entry)}</div></div>`).join('');

  if (check.valid) {
    jointArtifactText.textContent = `Public key ready • ρ = ${bytesToHex(keypair.publicKey.rho, 12)}…`;
    setStatus('success', 'Distributed key generation succeeded. Both parties now hold only their own additive shares.');
  } else {
    setStatus('danger', 'Distributed key generation failed verification.');
  }

  renderStats([
    { label: 'Scenario', value: '2-of-2' },
    { label: 'Key status', value: check.valid ? 'Ready' : 'Failed' },
    { label: 'Verifier', value: 'Standard ML-DSA-65' },
    { label: 'Public key', value: `${keypair.publicKey.raw.length} bytes` },
    { label: 'Research status', value: 'Not standardized' },
    { label: 'Backend', value: 'None' },
  ]);

  return keypair;
}

async function runSigningDemo(): Promise<void> {
  setBusyState(true);
  try {
    const currentKeypair = await ensureKeypair();
    const message = encodeText(messageInput.value);

    if (!phoneEnabled) {
      const blocked = await singlePartyAttemptFails(message, currentKeypair, 'server');
      jointArtifactText.textContent = blocked ? 'Signing blocked: phone share missing.' : 'Unexpected single-party success.';
      setStatus(
        blocked ? 'warning' : 'danger',
        blocked
          ? 'The phone is disabled, so the 2-of-2 protocol cannot complete — the server\'s lone attempt was rejected by the standard verifier.'
          : 'CUSTODY BROKEN: the server signed alone and the standard verifier accepted it.',
      );
      renderStats([
        { label: 'Scenario', value: '2-of-2 custody' },
        { label: 'Signature', value: '—' },
        { label: 'Sign time', value: '—' },
        { label: 'Verifier', value: blocked ? 'Sign blocked' : 'Unexpected' },
      ]);
      setVerdict(verdictSig, 'bad', 'Signature valid', 'No signature — phone share missing');
      // Derived from the measured drop-one result, never asserted. `blocked` is
      // true only when the server's lone share actually produced a signature the
      // standard verifier REJECTED. If a single party ever did forge, this card
      // must go red rather than congratulate the demo on a property it lost.
      setVerdict(
        verdictTrust,
        blocked ? 'good' : 'bad',
        'Custody enforced',
        blocked
          ? 'PASS — server\'s lone share signed, and the standard verifier rejected it'
          : 'FAIL — a single party produced a signature the verifier ACCEPTED',
      );
      protocolLog.innerHTML = `
        <div class="log-row ${blocked ? 'log-reject' : 'log-ok'}">
          <div class="log-top"><strong>Drop-one test</strong><span>${blocked ? '2-of-2 enforced' : 'CUSTODY BROKEN'}</span></div>
          <div>${blocked
            ? 'The server signed with its own share alone (padding the phone half with zeros). The standard FIPS 204 verifier rejected the result, so one party cannot sign without the other.'
            : 'The server signed with its own share alone and the standard verifier ACCEPTED it. That must never happen — the 2-of-2 custody property is broken in this build.'}</div>
        </div>
      `;
      return;
    }

    setStatus('working', 'Both parties are participating. Combining shares and signing with standard ML-DSA-65…');
    const result = await thresholdSign(message, currentKeypair);
    renderSteps(result.steps);

    jointArtifactText.textContent = `σ = ${bytesToHex(result.signature, 20)}…`;
    const verifies = result.signatureVerifiesWithStandardMLDSA;
    // The signature is genuinely valid — but the key WAS reconstructed to make it,
    // so distributed-trust was NOT enforced. The banner must not read as an
    // unqualified "success"; pair the green signature result with an amber caveat.
    setStatus(
      verifies ? 'warning' : 'danger',
      verifies
        ? 'Signature is valid — but this build combined the key to make it. Custody achieved; key-non-reconstruction NOT achieved.'
        : 'The signature failed standard verification.',
    );

    renderStats([
      { label: 'Scenario', value: '2-of-2 custody' },
      { label: 'Signature', value: `${result.signature.length} bytes` },
      { label: 'Sign time', value: formatTime(result.signTimeMs) },
      { label: 'Verifier', value: verifies ? 'PASS' : 'FAIL' },
    ]);
    setVerdict(
      verdictSig,
      verifies ? 'good' : 'bad',
      'Signature valid',
      verifies ? 'PASS — standard FIPS 204 verifier accepts' : 'FAIL — verifier rejected',
    );
    // This is the honest core: the key was combined in one place, so the hard
    // property is NOT achieved. Red, always, on a successful escrow sign.
    setVerdict(
      verdictTrust,
      'bad',
      'Distributed-trust enforced',
      'NOT achieved — key was reconstructed to sign',
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unexpected error';
    setStatus('danger', `Signing aborted: ${message}`);
    protocolLog.innerHTML = `<div class="log-row log-reject">${escapeHtml(message)}</div>`;
  } finally {
    setBusyState(false);
  }
}

async function runBenchmarkDemo(): Promise<void> {
  setBusyState(true);
  try {
    await ensureKeypair();
    setStatus('working', 'Timing standalone signing versus the reconstruct-then-sign path…');
    const stats = await comparisonBenchmark(6);
    renderStats([
      { label: 'Scenario', value: '2-of-2 custody' },
      { label: 'Iterations', value: String(stats.iterations) },
      { label: 'Standalone', value: formatTime(stats.standaloneAvgTimeMs) },
      { label: 'Reconstruct+sign', value: formatTime(stats.reconstructThenSignAvgTimeMs) },
      { label: 'Overhead', value: `×${stats.overheadFactor}` },
      { label: 'Measured', value: 'Wall-clock only' },
    ]);
    protocolLog.innerHTML = `
      <div class="log-row log-ok">
        <div class="log-top"><strong>Measured timing</strong><span>Overhead ×${stats.overheadFactor}</span></div>
        <div>Only genuinely-measured wall-clock time is shown: standard signing vs combining the two byte shares and then signing. This build runs no real MPC, so no "bytes exchanged" figure is reported.</div>
      </div>
    `;
    setStatus('success', 'Timing complete. These are measured wall-clock numbers, not simulated MPC traffic.');
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unexpected error';
    setStatus('danger', `Benchmark failed: ${message}`);
  } finally {
    setBusyState(false);
  }
}

function clearSigningResults(): void {
  resetVerdicts();
  jointArtifactText.textContent = 'Awaiting a new signing run.';
  protocolLog.replaceChildren();
  signStats.replaceChildren();
}

function togglePhoneState(): void {
  clearSigningResults();
  phoneEnabled = !phoneEnabled;
  phoneIndicator.className = `dot ${phoneEnabled ? 'phone-dot' : 'off-dot'}`;
  updatePhoneToggleButton();
  setStatus(
    phoneEnabled ? 'idle' : 'warning',
    phoneEnabled
      ? 'Phone restored. Two-party signing is available again.'
      : 'Phone disabled. Any 2-of-2 signing attempt should now fail cleanly.',
  );
}

async function runInitialChecks(): Promise<void> {
  try {
    const currentKeypair = await ensureKeypair();
    const probeMessage = encodeText('drop-one-probe');
    const onePartyFails = await singlePartyAttemptFails(probeMessage, currentKeypair);
    const malformedAborts = await malformedPartyResponseAborts(probeMessage, currentKeypair);
    if (!onePartyFails || !malformedAborts) {
      setStatus('warning', 'The demo loaded, but one of the threshold safety checks needs attention.');
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unexpected error';
    setStatus('danger', `Initialization failed: ${message}`);
  }
}

// ---------------------------------------------------------------------------
// Exhibit 2 — interactive round trace (illustrative choreography, real toy math)
// ---------------------------------------------------------------------------

let traceRound: RoundTrace = computeRound();
let traceStep = 0;

function fmtPoly(p: number[]): string {
  return `[${p.map((v) => (v >= 0 ? ` ${v}` : `${v}`)).join(', ')}]`;
}

const traceLaneServer = getElement<HTMLDivElement>('#trace-lane-server-slots');
const traceLaneChannel = getElement<HTMLDivElement>('#trace-lane-channel-slots');
const traceLanePhone = getElement<HTMLDivElement>('#trace-lane-phone-slots');
const traceFlightLayer = getElement<HTMLDivElement>('#trace-flight-layer');
const traceNarration = getElement<HTMLDivElement>('#trace-narration');

const prefersReducedMotion = (): boolean =>
  window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;

/** A value chip placed in one of the three fixed lanes. */
interface Chip {
  lane: 'server' | 'phone' | 'channel';
  tone: 'server' | 'phone' | 'shared' | 'highlight' | 'accept' | 'reject';
  tag: string;
  value: string;
  /** If set, this chip flies from the given source lane into its lane on reveal. */
  flyFrom?: 'server' | 'phone';
}

interface TraceStepDef {
  title: string;
  next: string;
  narration(r: RoundTrace): string;
  chips(r: RoundTrace): Chip[];
}

const TRACE_STEPS: TraceStepDef[] = [
  {
    title: 'Step 1 — sample nonce shares',
    next: 'Next: values travel → commitment w',
    narration: () =>
      '<p>Each party independently samples a fresh random <strong>nonce share</strong> inside its own lane. Nothing has crossed the channel yet.</p>',
    chips: (r) => [
      { lane: 'server', tone: 'server', tag: 'y^S', value: fmtPoly(r.yServer) },
      { lane: 'phone', tone: 'phone', tag: 'y^P', value: fmtPoly(r.yPhone) },
    ],
  },
  {
    title: 'Step 2 — commitment w = A·y',
    next: 'Next: take the high bits w₁',
    narration: () =>
      '<p>Both nonce shares now <strong>travel across the shared channel</strong> and are summed into the public commitment <code>w</code>. (Illustrative: modelled as y^S + y^P; the matrix A is elided — see the caveat above.)</p>',
    chips: (r) => [
      { lane: 'server', tone: 'server', tag: 'y^S', value: fmtPoly(r.yServer) },
      { lane: 'phone', tone: 'phone', tag: 'y^P', value: fmtPoly(r.yPhone) },
      { lane: 'channel', tone: 'shared', tag: 'w = y^S + y^P', value: fmtPoly(r.w), flyFrom: 'server' },
    ],
  },
  {
    title: 'Step 3 — high bits w₁',
    next: 'Next: derive the challenge c',
    narration: () =>
      '<p>Only the <strong>high bits</strong> of w survive — the low bits drop as noise. This rounding is non-linear, which is exactly what makes ML-DSA hard to split.</p>',
    chips: (r) => [
      { lane: 'channel', tone: 'shared', tag: 'w', value: fmtPoly(r.w) },
      { lane: 'channel', tone: 'highlight', tag: 'w₁ = HighBits(w)', value: fmtPoly(r.w1) },
    ],
  },
  {
    title: 'Step 4 — Fiat–Shamir challenge c',
    next: 'Next: compute the responses z',
    narration: () =>
      '<p>Hashing w₁ (and the message) yields the shared <strong>challenge</strong> c — here a small ±1 polynomial. Both parties derive the same c from the channel.</p>',
    chips: (r) => [
      { lane: 'channel', tone: 'shared', tag: 'w₁', value: fmtPoly(r.w1) },
      { lane: 'channel', tone: 'highlight', tag: 'c = H(w₁, msg)', value: fmtPoly(r.c) },
    ],
  },
  {
    title: 'Step 5 — responses z = y + c·s₁',
    next: 'Next: check the norm bound',
    narration: () =>
      '<p>Each party computes its <strong>response share</strong> locally — nonce plus challenge times its own secret-key share s₁^i — then the two z-shares travel into the channel and are summed. The secret shares never leave their lanes.</p>',
    chips: (r) => [
      { lane: 'server', tone: 'server', tag: 'z^S = y^S + c·s₁^S', value: fmtPoly(r.zServer) },
      { lane: 'phone', tone: 'phone', tag: 'z^P = y^P + c·s₁^P', value: fmtPoly(r.zPhone) },
      { lane: 'channel', tone: 'shared', tag: 'z = z^S + z^P', value: fmtPoly(r.z), flyFrom: 'server' },
    ],
  },
  {
    title: 'Step 6 — infinity-norm check',
    next: 'Start a fresh round',
    narration: (r) => {
      const ok = r.accepted;
      return `<p>A <strong>secure comparison</strong> checks the largest coefficient of z stays under this trace's bound <code>B = ${TRACE_Z_BOUND}</code> — without revealing z if it fails. In ML-DSA that bound is <code>γ₁ − β</code> with <code>β = τ·η</code> (FIPS 204 Algorithm 7, line 23); B is its legible stand-in at these toy numbers.</p>
      <p class="small-note">${ok
        ? 'This round was accepted. In a real scheme z would now be published and the signature verifies with the standard verifier.'
        : 'This round was rejected. Press “Fresh randomness (restart)” to see the coordinated do-over that makes threshold ML-DSA expensive.'}</p>`;
    },
    chips: (r) => [
      { lane: 'channel', tone: 'shared', tag: 'z', value: fmtPoly(r.z) },
      {
        lane: 'channel',
        tone: r.accepted ? 'accept' : 'reject',
        tag: `‖z‖∞ = ${r.zNorm} ${r.accepted ? '<' : '≥'} B = ${TRACE_Z_BOUND}`,
        value: r.accepted ? '✓ ACCEPT — publish z' : '✕ REJECT — both restart',
      },
    ],
  },
];

function chipHtml(chip: Chip, isNew: boolean): string {
  return `<div class="trace-chip trace-chip-${chip.tone}${isNew && !chip.flyFrom ? ' trace-chip-pop' : ''}" data-lane="${chip.lane}">
      <span class="trace-tag">${escapeHtml(chip.tag)}</span>
      <code>${escapeHtml(chip.value)}</code>
    </div>`;
}

/**
 * Animate a landing chip flying from a source party lane into the channel.
 * Uses a transient clone in the fixed flight layer; the real chip is hidden
 * until the flight lands, then revealed. Respects prefers-reduced-motion.
 */
function flyChipIntoChannel(from: 'server' | 'phone'): void {
  const target = traceLaneChannel.querySelector<HTMLElement>('.trace-chip[data-fly="1"]');
  if (!target) return;
  const source = (from === 'server' ? traceLaneServer : traceLanePhone).querySelector<HTMLElement>('.trace-chip');
  if (!source || prefersReducedMotion()) {
    target.classList.remove('trace-chip-hidden');
    return;
  }
  const stageRect = traceStage.getBoundingClientRect();
  const srcRect = source.getBoundingClientRect();
  const dstRect = target.getBoundingClientRect();
  const clone = target.cloneNode(true) as HTMLElement;
  clone.classList.remove('trace-chip-hidden');
  clone.classList.add('trace-flight-chip');
  clone.style.left = `${srcRect.left - stageRect.left}px`;
  clone.style.top = `${srcRect.top - stageRect.top}px`;
  clone.style.width = `${dstRect.width}px`;
  traceFlightLayer.appendChild(clone);
  // Force layout, then translate to the destination.
  void clone.getBoundingClientRect();
  clone.style.transform = `translate(${dstRect.left - srcRect.left}px, ${dstRect.top - srcRect.top}px)`;
  clone.style.opacity = '1';
  const finish = (): void => {
    target.classList.remove('trace-chip-hidden');
    clone.remove();
  };
  clone.addEventListener('transitionend', finish, { once: true });
  // Safety fallback if transitionend does not fire.
  window.setTimeout(finish, 700);
}

function renderTrace(): void {
  traceFlightLayer.innerHTML = '';
  if (traceStep === 0) {
    traceLaneServer.innerHTML = '';
    traceLanePhone.innerHTML = '';
    traceLaneChannel.innerHTML = '';
    traceNarration.innerHTML =
      '<p class="small-note trace-placeholder">Press <strong>Reveal round 1</strong> to begin. Each press advances one step; value chips physically travel from the SERVER and PHONE lanes into the shared channel as the arithmetic lands.</p>';
    traceNextButton.textContent = 'Reveal round 1: sample nonces';
    return;
  }

  const def = TRACE_STEPS[traceStep - 1];
  const chips = def.chips(traceRound);

  const buckets: Record<'server' | 'phone' | 'channel', string[]> = { server: [], phone: [], channel: [] };
  let flyingFrom: 'server' | 'phone' | null = null;
  for (const chip of chips) {
    const isFly = Boolean(chip.flyFrom);
    let html = chipHtml(chip, true);
    if (isFly) {
      flyingFrom = chip.flyFrom!;
      // Mark the landing chip so the flight animation can find and reveal it.
      html = html.replace('class="trace-chip', 'data-fly="1" class="trace-chip trace-chip-hidden');
    }
    buckets[chip.lane].push(html);
  }
  traceLaneServer.innerHTML = buckets.server.join('') || '<span class="trace-lane-empty">—</span>';
  traceLanePhone.innerHTML = buckets.phone.join('') || '<span class="trace-lane-empty">—</span>';
  traceLaneChannel.innerHTML = buckets.channel.join('') || '<span class="trace-lane-empty">shared values appear here</span>';

  traceNarration.innerHTML = `<p class="trace-step-title">${escapeHtml(def.title)}</p>${def.narration(traceRound)}`;

  if (flyingFrom) {
    // Wait a frame so the lanes have laid out, then fly.
    requestAnimationFrame(() => flyChipIntoChannel(flyingFrom!));
  }

  if (traceStep >= TRACE_STEPS.length) {
    traceNextButton.textContent = traceRound.accepted ? 'Round accepted — start a new round' : 'Round rejected — restart with fresh randomness';
  } else {
    traceNextButton.textContent = def.next;
  }
}

function advanceTrace(): void {
  if (traceStep >= TRACE_STEPS.length) {
    // Completed a round — draw a fresh one and restart the walkthrough.
    traceRound = computeRound();
    traceStep = 0;
  }
  traceStep += 1;
  renderTrace();
}

function resetTrace(): void {
  traceRound = computeRound();
  traceStep = 0;
  renderTrace();
}

// ---------------------------------------------------------------------------
// What's-real panel — escrow vs. ideal contrast experiment
// ---------------------------------------------------------------------------

let contrastMode: 'escrow' | 'ideal' = 'escrow';

/**
 * The first five bytes of the REAL split secret key, plus their genuine sum
 * mod 256. Returns null until distributed key generation has run, so the panel
 * shows a placeholder rather than fabricated hex.
 */
function contrastKeyBytes(): { server: string; phone: string; key: string } | null {
  if (!keypair) return null;
  const s = keypair.serverShare.secretKeyShare.slice(0, 5);
  const p = keypair.phoneShare.secretKeyShare.slice(0, 5);
  const hex = (b: Uint8Array): string => Array.from(b, (v) => v.toString(16).padStart(2, '0')).join(' ');
  const combined = Uint8Array.from(s, (v, i) => (v + p[i]) % 256);
  return { server: hex(s), phone: hex(p), key: hex(combined) };
}

function renderContrast(): void {
  contrastEscrowButton.setAttribute('aria-pressed', String(contrastMode === 'escrow'));
  contrastIdealButton.setAttribute('aria-pressed', String(contrastMode === 'ideal'));

  // These must be the REAL split-key bytes, and the key row must be their actual
  // sum mod 256 — this panel sits directly under the widget that teaches
  // `server + phone (mod 256) = key byte`, so a learner can and will check the
  // arithmetic. Hardcoded hex that does not add up is a lie the page tells about
  // its own primitive. Before the keypair exists we show placeholders instead of
  // inventing bytes.
  const contrast = contrastKeyBytes();
  const serverBytes = contrast ? `${contrast.server} …` : '— (generating key…)';
  const phoneBytes = contrast ? `${contrast.phone} …` : '— (generating key…)';
  const keyBytes = contrast ? `${contrast.key} …` : '—';

  if (contrastMode === 'escrow') {
    contrastView.innerHTML = `
      <div class="contrast-row">
        <div class="contrast-share"><span class="contrast-tag">SERVER share</span><code>${serverBytes}</code></div>
        <span class="contrast-op" aria-hidden="true">+</span>
        <div class="contrast-share"><span class="contrast-tag">PHONE share</span><code>${phoneBytes}</code></div>
      </div>
      <div class="contrast-key contrast-key-live">
        <span class="contrast-tag">Full secret key buffer</span>
        <code>${keyBytes} <span class="contrast-flag">◉ MATERIALIZED IN MEMORY</span></code>
      </div>
      <p class="small-note"><strong>This build (escrow):</strong> to sign, both shares are combined into the whole secret key in one place. It lights up red because at that instant a single machine holds the entire key — the exact thing a real threshold scheme must never allow. This is honest split-custody, not threshold signing.</p>`;
  } else {
    contrastView.innerHTML = `
      <p class="small-note"><strong>Real threshold (never combine)</strong> — and it is <strong>executed here, not animated from a script</strong>. Pressing run performs a genuine two-party lattice signing round: each party samples its own nonce, computes its response from its own secret share, rejection-samples, and a verifier written for this scheme checks the result. Every value shown below comes out of that run.</p>
      <p class="small-note toy-scale-note" role="note">
        <strong>Toy parameters, stated plainly.</strong> This side-scheme is
        <code>n = ${TOY_N}</code>, <code>q = ${TOY_Q}</code>, <code>k = l = ${TOY_K}</code>,
        <code>η = ${TOY_ETA}</code>, <code>τ = ${TOY_TAU}</code>, <code>γ₁ = ${TOY_GAMMA1}</code>
        — a module-SIS Fiat–Shamir-with-aborts signature at dimensions that carry
        <strong>no security</strong> and are <strong>not FIPS 204</strong>. It has its own verifier;
        no standard ML-DSA verifier accepts its output. What is real is the protocol: the full
        secret <code>s = s^S + s^P</code> is never assembled by anyone, in any step, and the
        rejection sampling and norm checks genuinely run. The headline ML-DSA-65 exhibit is the
        opposite trade — real parameters and a standard signature, but the key gets combined.
      </p>
      <div class="button-row ideal-controls" role="group" aria-label="Run the never-combine protocol">
        <button id="ideal-play" class="primary-button" type="button" aria-controls="ideal-stage ideal-verdict">▶ Run the never-combine round</button>
        <button id="ideal-tamper-norm" class="secondary-button" type="button" aria-controls="ideal-stage ideal-verdict">Corrupt the phone's z-share (over the bound)</button>
        <button id="ideal-tamper-nudge" class="secondary-button" type="button" aria-controls="ideal-stage ideal-verdict">Corrupt it by one unit</button>
      </div>
      <div id="ideal-stage" class="ideal-stage" role="region" aria-label="Never-combine threshold round" aria-live="polite">
        <div class="ideal-lanes">
          <div class="ideal-lane ideal-lane-server">
            <span class="ideal-lane-head">SERVER (holds s₁^S only)</span>
            <div id="ideal-server-slot" class="ideal-slot"></div>
          </div>
          <div class="ideal-lane ideal-lane-channel">
            <span class="ideal-lane-head">SHARED CHANNEL (only masked z-shares cross)</span>
            <div id="ideal-channel-slot" class="ideal-slot ideal-channel-slot"></div>
          </div>
          <div class="ideal-lane ideal-lane-phone">
            <span class="ideal-lane-head">PHONE (holds s₁^P only)</span>
            <div id="ideal-phone-slot" class="ideal-slot"></div>
          </div>
        </div>
        <div id="ideal-flight-layer" class="ideal-flight-layer" aria-hidden="true"></div>
        <div id="ideal-keybuf" class="ideal-keybuf">
          <span class="contrast-tag">Full secret key buffer</span>
          <code><s>ff 04 f4 ff fb …</s> <span class="contrast-flag contrast-flag-ok">✓ NEVER ASSEMBLED</span></code>
        </div>
        <p id="ideal-caption" class="small-note ideal-caption">Press <strong>Run the never-combine round</strong>. Watch the greyed key buffer at the bottom: in this path it is never filled in — the whole point of a real threshold scheme.</p>
      </div>
      <div id="ideal-verdict" class="ideal-verdict" role="status" aria-live="polite">
        <p class="small-note">No round has been run yet, so no verdict is claimed.</p>
      </div>
      <div id="ideal-attempts" class="ideal-attempts"></div>`;
    wireIdealStage();
  }
}

// ---------------------------------------------------------------------------
// Ideal-threshold animated sequence (the positive counterpart to escrow):
// each party computes z^i locally, the z-shares fly across the channel, and
// only their SUM z is published — the full key buffer is never assembled.
// ---------------------------------------------------------------------------

let idealPlaying = false;
let idealRevision = 0;
/** The toy setup is created once and reused, so the same public key persists. */
let toySetup: ToySetup | null = null;
/** The most recent executed outcome — every rendered value is read from it. */
let toyOutcome: ToySignOutcome | null = null;

interface IdealStep {
  caption: string;
  server?: string;
  phone?: string;
  channel?: string;
  fly?: 'server' | 'phone';
}

function idealChip(tone: string, tag: string, value: string): string {
  return `<div class="ideal-chip ideal-chip-${tone}"><span class="contrast-tag">${escapeHtml(tag)}</span><code>${escapeHtml(value)}</code></div>`;
}

const fmtCoeffs = (values: number[]): string => `[${values.join(', ')}, …]`;

/**
 * Build the walkthrough from a REAL outcome. There are no literals here: every
 * coefficient and every norm was produced by the run being narrated, and the
 * shape of the walkthrough itself changes with what the run did.
 */
function idealSteps(outcome: ToySignOutcome): IdealStep[] {
  const last = outcome.attempts[outcome.attempts.length - 1];
  const restartLine =
    outcome.restarts === 0
      ? 'The first attempt cleared both norm checks.'
      : `${outcome.restarts} attempt${outcome.restarts === 1 ? '' : 's'} were thrown away first — every rejection is a coordinated restart.`;

  const opening: IdealStep = {
    caption:
      `Each party sampled its own nonce y^i and published only the commitment w^i = A·y^i. ` +
      `The challenge c = SampleInBall(SHAKE256(message ‖ w)) was then derived by both from the ` +
      `same public value. ${restartLine}`,
    server: idealChip('server', 's^S, y^S (local)', 'never sent'),
    phone: idealChip('phone', 's^P, y^P (local)', 'never sent'),
    channel: idealChip('shared', 'c (τ = ' + TOY_TAU + ' non-zero coefficients)', 'derived from w'),
  };

  if (outcome.status === 'rejected-by-norm-check') {
    return [
      opening,
      {
        caption:
          `Both parties passed their OWN norm check this round (server ‖z^S‖∞ = ${last.serverNorm}, ` +
          `phone ‖z^P‖∞ = ${last.phoneNorm}, bound ${last.bound}). Then the phone's share was ` +
          `corrupted on its way across the channel.`,
        server: idealChip('server', 'z^S — own check', `‖z^S‖∞ = ${last.serverNorm} < ${last.bound} ✓`),
        phone: idealChip('reject', 'z^P — CORRUPTED', outcome.tamperDetail ?? 'tampered'),
      },
      {
        caption:
          `The receiving party re-measured the incoming share and it was over the bound, so the ` +
          `protocol refused to combine. No signature exists to verify — the failure happened before ` +
          `anything was published.`,
        server: idealChip('server', 'z^S', 'held, not combined'),
        phone: idealChip('reject', 'z^P', `‖z^P‖∞ = ${outcome.rejectedNorm} ≥ ${last.bound}`),
        channel: idealChip('reject', 'NORM CHECK REJECTED', 'nothing published'),
      },
    ];
  }

  if (outcome.status === 'out-of-attempts' || !outcome.sample || !outcome.verification) {
    return [
      opening,
      {
        caption:
          `Rejection sampling never converged inside the ${outcome.attempts.length}-attempt budget, ` +
          `so no signature was produced. Nothing is claimed about the scheme from this run.`,
        channel: idealChip('reject', 'OUT OF ATTEMPTS', 'no signature'),
      },
    ];
  }

  const { sample, verification } = outcome;
  const support = sample.challengeSupport
    .map((entry) => `${entry.value > 0 ? '+' : '−'}1·X^${entry.index}`)
    .join(' ');

  const verdictChip = verification.accepted
    ? idealChip('accept', 'VERIFIER ACCEPTS', `‖z‖∞ = ${verification.zNorm} < ${verification.zBound}, challenge matches`)
    : idealChip(
        'reject',
        'VERIFIER REJECTS',
        verification.failedCheck === 'norm'
          ? `‖z‖∞ = ${verification.zNorm} ≥ ${verification.zBound}`
          : `challenge mismatch: A·z − c·t does not re-derive c`,
      );

  return [
    { ...opening, channel: idealChip('shared', `c = ${support} …`, 'both parties derived it') },
    {
      caption:
        `Each party computed z^i = y^i + c·s^i from its OWN secret share and checked its own ` +
        `∞-norm against ${last.bound}. Server measured ${last.serverNorm}, phone measured ` +
        `${last.phoneNorm}. Neither share of s left its lane.` +
        (outcome.tamperDetail ? ` Then you corrupted the phone's share: ${outcome.tamperDetail}` : ''),
      server: idealChip('server', 'z^S (first coefficients)', fmtCoeffs(sample.serverZ)),
      phone: idealChip(
        outcome.tamper === 'none' ? 'phone' : 'reject',
        outcome.tamper === 'none' ? 'z^P (first coefficients)' : 'z^P — CORRUPTED',
        fmtCoeffs(sample.phoneZ),
      ),
    },
    {
      caption:
        'Only the masked z-shares crossed the channel, and only their sum was published. ' +
        'A z-share on its own reveals nothing — that is what the rejection sampling buys.',
      server: idealChip('server', 'z^S', fmtCoeffs(sample.serverZ)),
      phone: idealChip(outcome.tamper === 'none' ? 'phone' : 'reject', 'z^P', fmtCoeffs(sample.phoneZ)),
      channel: idealChip('shared', 'z = z^S + z^P (published)', fmtCoeffs(sample.combinedZ)),
      fly: 'server',
    },
    {
      caption: verification.accepted
        ? 'The verifier recomputed A·z − c·t, re-derived the challenge from it, and it matched. ' +
          'The full secret key buffer below was never assembled anywhere — not by the server, not by ' +
          'the phone, not by this page. That is what a real threshold signature looks like.'
        : 'The verifier recomputed A·z − c·t and re-derived the challenge. It did not match the one ' +
          'in the signature, so the signature is rejected. Note which check caught it: the norm check ' +
          'waved this through, and only the Fiat–Shamir recomputation noticed.',
      server: idealChip('server', 's^S', 'never revealed'),
      phone: idealChip('phone', 's^P', 'never revealed'),
      channel: verdictChip,
    },
  ];
}

function idealSetKeyBuf(state: 'idle' | 'never'): void {
  const buf = document.querySelector<HTMLDivElement>('#ideal-keybuf');
  if (!buf) return;
  buf.classList.toggle('ideal-keybuf-never', state === 'never');
}

function idealFly(from: 'server' | 'phone'): void {
  const layer = document.querySelector<HTMLDivElement>('#ideal-flight-layer');
  const stage = document.querySelector<HTMLDivElement>('#ideal-stage');
  const target = document.querySelector<HTMLElement>('#ideal-channel-slot .ideal-chip');
  const source = document.querySelector<HTMLElement>(`#ideal-${from}-slot .ideal-chip`);
  if (!layer || !stage || !target || !source) return;
  if (prefersReducedMotion()) return;
  const stageRect = stage.getBoundingClientRect();
  const srcRect = source.getBoundingClientRect();
  const dstRect = target.getBoundingClientRect();
  target.style.visibility = 'hidden';
  const clone = target.cloneNode(true) as HTMLElement;
  clone.style.visibility = 'visible';
  clone.classList.add('ideal-flight-chip');
  clone.style.left = `${srcRect.left - stageRect.left}px`;
  clone.style.top = `${srcRect.top - stageRect.top}px`;
  clone.style.width = `${dstRect.width}px`;
  layer.appendChild(clone);
  void clone.getBoundingClientRect();
  clone.style.transform = `translate(${dstRect.left - srcRect.left}px, ${dstRect.top - srcRect.top}px)`;
  const finish = (): void => {
    target.style.visibility = 'visible';
    clone.remove();
  };
  clone.addEventListener('transitionend', finish, { once: true });
  window.setTimeout(finish, 700);
}

function renderIdealStep(steps: IdealStep[], i: number): void {
  const serverSlot = document.querySelector<HTMLDivElement>('#ideal-server-slot');
  const phoneSlot = document.querySelector<HTMLDivElement>('#ideal-phone-slot');
  const channelSlot = document.querySelector<HTMLDivElement>('#ideal-channel-slot');
  const caption = document.querySelector<HTMLParagraphElement>('#ideal-caption');
  if (!serverSlot || !phoneSlot || !channelSlot || !caption) return;
  const step = steps[i];
  serverSlot.innerHTML = step.server ?? '';
  phoneSlot.innerHTML = step.phone ?? '';
  channelSlot.innerHTML = step.channel ?? '<span class="trace-lane-empty">masked z-shares appear here</span>';
  caption.innerHTML = step.caption;
  // The key buffer is never assembled in this path — that is the whole point,
  // and it is a fact about toy-threshold.ts, not a styling choice.
  idealSetKeyBuf('never');
  if (step.fly) requestAnimationFrame(() => idealFly(step.fly!));
}

/** Per-attempt rejection-sampling trace, straight from the executed rounds. */
function renderIdealAttempts(outcome: ToySignOutcome): void {
  const host = document.querySelector<HTMLDivElement>('#ideal-attempts');
  if (!host) return;
  const rows = outcome.attempts
    .map(
      (attempt) => `
      <div class="abort-row ${attempt.accepted ? 'abort-accept' : 'abort-reject'}">
        <span class="abort-icon" aria-hidden="true">${attempt.accepted ? '✓' : '↻'}</span>
        <span class="abort-label">Attempt ${attempt.attempt}</span>
        <code>server ‖z^S‖∞ = ${attempt.serverNorm} ${attempt.serverAccepted ? '&lt;' : '≥'} ${attempt.bound}
          · phone ‖z^P‖∞ = ${attempt.phoneNorm} ${attempt.phoneAccepted ? '&lt;' : '≥'} ${attempt.bound}</code>
        <span class="abort-state">${attempt.accepted ? 'BOTH ACCEPT' : 'REJECT — both parties restart'}</span>
      </div>`,
    )
    .join('');
  host.innerHTML = `
    <div class="abort-counter"><strong>${outcome.restarts}</strong> coordinated restart${outcome.restarts === 1 ? '' : 's'}
      in this run, measured — ${outcome.attempts.length} attempt${outcome.attempts.length === 1 ? '' : 's'}
      in ${outcome.elapsedMs.toFixed(1)} ms.</div>
    ${rows}`;
}

/** The verdict, stating only what this run established. */
function renderIdealVerdict(outcome: ToySignOutcome): void {
  const host = document.querySelector<HTMLDivElement>('#ideal-verdict');
  if (!host) return;

  if (outcome.status === 'rejected-by-norm-check') {
    host.innerHTML = `
      <div class="verdict-card verdict-bad" data-ideal-verdict="norm-rejected">
        <span class="verdict-icon" aria-hidden="true">✕</span>
        <span class="verdict-body">
          <span class="verdict-label">Norm check rejected the ${outcome.rejectedShare} share</span>
          <span class="verdict-state">Measured ‖z‖∞ = ${outcome.rejectedNorm} against the per-share bound
            ${TOY_PER_PARTY_BOUND}. No signature was produced, so there is nothing to verify.
            ${escapeHtml(outcome.tamperDetail ?? '')}</span>
        </span>
      </div>`;
    return;
  }

  if (outcome.status === 'out-of-attempts' || !outcome.verification) {
    host.innerHTML = `
      <div class="verdict-card verdict-bad" data-ideal-verdict="out-of-attempts">
        <span class="verdict-icon" aria-hidden="true">✕</span>
        <span class="verdict-body">
          <span class="verdict-label">Rejection sampling did not converge</span>
          <span class="verdict-state">${outcome.attempts.length} attempts, no accepted round. No claim is made.</span>
        </span>
      </div>`;
    return;
  }

  const v = outcome.verification;
  const accepted = v.accepted;
  host.innerHTML = `
    <div class="verdict-card ${accepted ? 'verdict-good' : 'verdict-bad'}" data-ideal-verdict="${accepted ? 'accepted' : v.failedCheck}">
      <span class="verdict-icon" aria-hidden="true">${accepted ? '✓' : '✕'}</span>
      <span class="verdict-body">
        <span class="verdict-label">Toy verifier ${accepted ? 'ACCEPTS' : 'REJECTS'} this signature</span>
        <span class="verdict-state">
          Norm check: ‖z‖∞ = ${v.zNorm} ${v.normOk ? '&lt;' : '≥'} ${v.zBound} — ${v.normOk ? 'pass' : 'FAIL'}.
          Fiat–Shamir check: re-deriving the challenge from A·z − c·t ${v.challengeOk ? 'reproduced c — pass' : 'did NOT reproduce c — FAIL'}.
          ${outcome.tamperDetail ? escapeHtml(outcome.tamperDetail) : ''}
        </span>
      </span>
    </div>
    <div class="verdict-card verdict-good" data-ideal-verdict="never-combined">
      <span class="verdict-icon" aria-hidden="true">✓</span>
      <span class="verdict-body">
        <span class="verdict-label">Secret never combined</span>
        <span class="verdict-state">Each party's s-share stayed inside a closure it never returns;
          the signing routine holds no variable containing s^S + s^P. This is the property the
          ML-DSA-65 exhibit above cannot reach — bought here by giving up real parameters.</span>
      </span>
    </div>`;
}

async function playIdeal(tamper: ToyTamper = 'none'): Promise<void> {
  if (idealPlaying) return;
  const revision = ++idealRevision;
  const buttons = ['#ideal-play', '#ideal-tamper-norm', '#ideal-tamper-nudge']
    .map((id) => document.querySelector<HTMLButtonElement>(id))
    .filter((b): b is HTMLButtonElement => b !== null);
  idealPlaying = true;
  for (const button of buttons) button.disabled = true;

  try {
    if (!toySetup) toySetup = toyDkg();
    const message = encodeText(messageInput.value);
    // The protocol runs for real, right here, before anything is rendered.
    toyOutcome = toyThresholdSign(message, toySetup, tamper);

    const steps = idealSteps(toyOutcome);
    renderIdealVerdict(toyOutcome);
    renderIdealAttempts(toyOutcome);
    const delay = prefersReducedMotion() ? 250 : 1000;
    for (let i = 0; i < steps.length; i += 1) {
      if (revision !== idealRevision) return;
      renderIdealStep(steps, i);
      if (i < steps.length - 1) {
        await new Promise((resolve) => window.setTimeout(resolve, delay));
      }
    }
  } finally {
    if (revision === idealRevision) {
      idealPlaying = false;
      for (const button of buttons) button.disabled = false;
      const playButton = document.querySelector<HTMLButtonElement>('#ideal-play');
      if (playButton) playButton.textContent = '↻ Run it again (fresh randomness)';
    }
  }
}

function wireIdealStage(): void {
  document
    .querySelector<HTMLButtonElement>('#ideal-play')
    ?.addEventListener('click', () => void playIdeal('none'));
  document
    .querySelector<HTMLButtonElement>('#ideal-tamper-norm')
    ?.addEventListener('click', () => void playIdeal('inflate'));
  document
    .querySelector<HTMLButtonElement>('#ideal-tamper-nudge')
    ?.addEventListener('click', () => void playIdeal('nudge'));
}

// ---------------------------------------------------------------------------
// Exhibit 1 — aborts / restart-cost micro-demo
// ---------------------------------------------------------------------------

function runAbortsDemo(): void {
  const { attempts, rejections } = computeUntilAccepted();
  const rows = attempts
    .map((a, i) => {
      const accepted = a.accepted;
      return `
        <div class="abort-row ${accepted ? 'abort-accept' : 'abort-reject'}">
          <span class="abort-icon" aria-hidden="true">${accepted ? '✓' : '↻'}</span>
          <span class="abort-label">Attempt ${i + 1}</span>
          <code>‖z‖∞ = ${a.zNorm} ${accepted ? '&lt;' : '≥'} B=${TRACE_Z_BOUND}</code>
          <span class="abort-state">${accepted ? 'ACCEPT' : 'REJECT — both parties discard & restart'}</span>
        </div>`;
    })
    .join('');
  abortsView.innerHTML = `
    <div class="abort-counter"><strong>${rejections}</strong> coordinated restart${rejections === 1 ? '' : 's'} before one round was accepted.</div>
    ${rows}
    <p class="small-note">Every REJECT above is a full round both parties threw away. In a single signer that is cheap; across parties it multiplies the messaging cost — the ×overhead you can measure with “Run quick benchmark”.</p>`;
}

// ---------------------------------------------------------------------------
// Live additive-share combine (real bytes from the split key)
// ---------------------------------------------------------------------------

let shareByteIndex = 0;
let shareCombined = false;

function currentShareBytes(): { server: number; phone: number; key: number } | null {
  if (!keypair) return null;
  const s = keypair.serverShare.secretKeyShare;
  const p = keypair.phoneShare.secretKeyShare;
  const idx = shareByteIndex % s.length;
  const server = s[idx];
  const phone = p[idx];
  return { server, phone, key: (server + phone) % 256 };
}

function renderShareDemo(): void {
  const bytes = currentShareBytes();
  if (!bytes) {
    shareServerByte.textContent = '—';
    sharePhoneByte.textContent = '—';
    shareResultByte.textContent = '?';
    return;
  }
  shareServerByte.textContent = String(bytes.server);
  sharePhoneByte.textContent = String(bytes.phone);
  if (shareCombined) {
    shareResultByte.textContent = String(bytes.key);
    shareResultByte.classList.add('share-byte-revealed');
    shareCombineNote.textContent = `${bytes.server} + ${bytes.phone} = ${bytes.server + bytes.phone}, and ${bytes.server + bytes.phone} mod 256 = ${bytes.key}. That is byte ${shareByteIndex % (keypair?.serverShare.secretKeyShare.length ?? 1)} of the real ML-DSA-65 secret key — recovered only by summing both shares.`;
  } else {
    shareResultByte.textContent = '?';
    shareResultByte.classList.remove('share-byte-revealed');
    shareCombineNote.textContent = 'Each share is uniform on 0–255, so neither byte alone tells you anything. Only their sum mod 256 recovers the secret byte.';
  }
}

updatePhoneToggleButton();
renderTrace();
renderContrast();
resetVerdicts();
renderShareDemo();

traceNextButton.addEventListener('click', () => {
  advanceTrace();
});

traceResetButton.addEventListener('click', () => {
  resetTrace();
});

contrastEscrowButton.addEventListener('click', () => {
  contrastMode = 'escrow';
  idealRevision++;
  idealPlaying = false;
  renderContrast();
});

contrastIdealButton.addEventListener('click', () => {
  contrastMode = 'ideal';
  idealRevision++;
  idealPlaying = false;
  renderContrast();
});

abortsRunButton.addEventListener('click', () => {
  runAbortsDemo();
});

shareCombineButton.addEventListener('click', () => {
  shareCombined = true;
  renderShareDemo();
});

shareRerollButton.addEventListener('click', () => {
  shareByteIndex += 1;
  shareCombined = false;
  renderShareDemo();
});

messageInput.addEventListener('input', () => {
  clearSigningResults();
  setStatus('idle', 'Message changed. Run signing to verify the new message.');
  idealRevision++;
  idealPlaying = false;
  toyOutcome = null;
  if (contrastMode === 'ideal') renderContrast();
});

signButton.addEventListener('click', () => {
  void runSigningDemo();
});

benchmarkButton.addEventListener('click', () => {
  void runBenchmarkDemo();
});

phoneToggleButton.addEventListener('click', () => {
  togglePhoneState();
});

/** The exhibit strip underlines the exhibit being read: the one whose top most
 * recently passed just under the sticky top bar. A strip link lands its exhibit
 * at the html scroll-padding-top plus the target's scroll-margin-top (88 + 96
 * px), so a little more than that counts as "reached". Exhibits 1 and 2 share a
 * row on a desktop; when two tops tie, the one the reader jumped to wins. */
const stripLinks = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
function markCurrentExhibit(): void {
  let current = -1;
  let currentTop = -Infinity;
  stripLinks.forEach((link, index) => {
    const target = document.getElementById(link.hash.slice(1));
    if (!target) return;
    const top = Math.round(target.getBoundingClientRect().top);
    if (top > 200) return;
    if (top > currentTop || (top === currentTop && link.hash === location.hash)) {
      current = index;
      currentTop = top;
    }
  });
  stripLinks.forEach((link, index) => {
    if (index === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  });
}
let stripFrame = 0;
window.addEventListener(
  'scroll',
  () => {
    if (stripFrame) return;
    stripFrame = requestAnimationFrame(() => {
      stripFrame = 0;
      markCurrentExhibit();
    });
  },
  { passive: true },
);
window.addEventListener('hashchange', markCurrentExhibit);
markCurrentExhibit();

void runInitialChecks();
