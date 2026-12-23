// ── Iron Letter — Main Entry ─────────────────────────────────────────

import "./style.css";
import * as ecies from "./crypto/ecies";
import * as rsa from "./crypto/rsa";
import type { EcdhDemo } from "./crypto/ecies";
import { runMitm, type MitmRun } from "./crypto/mitm";
import { measure, measureAverage, emptyMetrics, type Metrics } from "./crypto/metrics";
import { runStartupSelfTest } from "./crypto/selftest";
import { buildShareUrl, parseCurrentUrl } from "./keyurl";
import { generateQrSvg } from "./qr";
import {
  SUCI_SPEC, generateHomeNetworkKeys, hex, openProfileA, packMsin, sealProfileA,
  unpackMsin,
} from "./crypto/suci";

// ── Boot self-test ───────────────────────────────────────────────────

function checkWebCrypto(): boolean {
  return (
    typeof crypto !== "undefined" &&
    typeof crypto.subtle !== "undefined" &&
    typeof crypto.subtle.generateKey === "function"
  );
}

// ── State ────────────────────────────────────────────────────────────

// Two-party ("Alice → Bob") model. Each party gets its OWN keypair so a
// learner encrypts to SOMEONE ELSE's public key — the whole point of asymmetry.
// `bob` is the recipient (his public key is the seal default, his private key
// opens the letter). `eve` is an eavesdropper whose private key is offered as a
// one-click "wrong key" so decryption visibly fails with a GCM auth error.
interface Party {
  publicKey: CryptoKey | null;
  privateKey: CryptoKey | null;
  publicKeyB64: string;
  privateKeyB64: string;
}

type SealField = "seal-recipient-pk" | "seal-message";

interface AlgoState {
  // "You"/Alice keep the historical field names for backward compatibility
  // (deep links, share URLs, self-test all reference these).
  publicKey: CryptoKey | null;
  privateKey: CryptoKey | null;
  publicKeyB64: string;
  privateKeyB64: string;
  bob: Party; // the recipient
  eve: Party; // the eavesdropper (wrong key for the failure demo)
  ciphertext: string;
  metrics: Metrics;
  sealStatus: { kind: "ok" | "error"; text: string; invalidFields?: SealField[] } | null;
  ecdhDemo: EcdhDemo | null; // ECIES convergence panel
  keygenBusy: boolean;
  keygenError: string | null;
  recipientB64: string | null; // recipient override from an edit or deep link
  sealDraft: string;
  sealRevision: number;
  sealBusy: boolean;
  openKeyDraft: string | null;
  openCiphertextDraft: string | null;
}

function emptyParty(): Party {
  return { publicKey: null, privateKey: null, publicKeyB64: "", privateKeyB64: "" };
}

type Tab = "ecies" | "rsa2048" | "rsa4096" | "compare" | "suci";
type SelfTestState =
  | { status: "running"; message: string }
  | { status: "passed"; message: string }
  | { status: "failed"; message: string };

let currentTab: Tab = "ecies";
let selfTestState: SelfTestState = {
  status: "running",
  message: "Checking P-256 and RSA-2048 round trips with fresh test keys…",
};
type Theme = "dark" | "light";
const qrVisible: Record<"ecies" | "rsa2048" | "rsa4096", boolean> = { ecies: false, rsa2048: false, rsa4096: false };

function emptyAlgoState(): AlgoState {
  return {
    publicKey: null, privateKey: null, publicKeyB64: "", privateKeyB64: "",
    bob: emptyParty(), eve: emptyParty(),
    ciphertext: "", metrics: emptyMetrics(), sealStatus: null, ecdhDemo: null, keygenBusy: false, keygenError: null, recipientB64: null,
    sealDraft: "", sealRevision: 0, sealBusy: false, openKeyDraft: null, openCiphertextDraft: null,
  };
}

const state: Record<"ecies" | "rsa2048" | "rsa4096", AlgoState> = {
  ecies: emptyAlgoState(),
  rsa2048: emptyAlgoState(),
  rsa4096: emptyAlgoState(),
};

// The man-in-the-middle exhibit keeps its own state: it generates fresh keys per
// run (Bob, Eve, and their long-term identity keys), so it does not depend on
// the workbench's keygen step.
const mitm: { message: string; tamper: boolean; run: MitmRun | null } = {
  message: "Meet me at the north gate at eight. — Alice",
  tamper: false,
  run: null,
};

// Number of samples per Seal and Open operation in the Compare benchmark.
const BENCH_ITERATIONS = 25;
const BENCH_MESSAGE = new TextEncoder().encode(
  "Iron Letter benchmark — the quick brown fox jumps over the lazy dog."
);
// Classical reference strengths from NIST SP 800-57 Part 1 Rev. 5, Table 2.
// The RSA-4096 modulus lies between the sizes in two reference rows.
const CLASSICAL_STRENGTH = {
  ecies: "~128 bits",
  rsa2048: "~112 bits",
  rsa4096: "128–192-bit reference bracket",
};
type Algorithm = keyof typeof state;
type BatchTiming = Pick<Awaited<ReturnType<typeof measureAverage>>, "medianMs" | "minMs" | "maxMs">;
interface BenchmarkResult {
  keygenTimeMs: number;
  publicKeySizeBytes: number;
  privateKeySizeBytes: number;
  ciphertextSizeBytes: number;
  seal: BatchTiming;
  open: BatchTiming;
}
let benchmarkResults: Record<Algorithm, BenchmarkResult> | null = null;
let benchmarkRunning = false;
let benchmarkFailed = false;

type SuciScenario = "profile-a" | "null" | "emergency";
const SUCI_MSIN_ERROR = "Enter 1–9 decimal subscriber digits for the 274012 example.";
const suci: {
  scenario: SuciScenario;
  msin: string;
  tamper: boolean;
  home: CryptoKeyPair | null;
  result: {
    schemeOutput: string;
    ephemeral: string;
    ciphertext: string;
    mac: string;
    recovered: string;
    rejected: boolean;
  } | null;
  error: string;
} = {
  scenario: "profile-a", msin: "001002086", tamper: false,
  home: null, result: null, error: "",
};
let suciRunId = 0;
let pendingSuciRunId: number | null = null;
let suciBusy = false;

// ── UI Rendering ─────────────────────────────────────────────────────

const app = document.getElementById("app")!;

function getCurrentTheme(): Theme {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function getThemeButtonState(theme: Theme): { icon: string; ariaLabel: string } {
  if (theme === "dark") {
    return { icon: "🌙", ariaLabel: "Switch to light mode" };
  }
  return { icon: "☀️", ariaLabel: "Switch to dark mode" };
}

function applyTheme(theme: Theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("theme", theme);
  const btn = document.getElementById("btn-theme") as HTMLButtonElement | null;
  if (!btn) return;
  const next = getThemeButtonState(theme);
  btn.textContent = next.icon;
  btn.setAttribute("aria-label", next.ariaLabel);
}

function render() {
  const themeState = getThemeButtonState(getCurrentTheme());
  app.innerHTML = `
    <div class="max-w-4xl mx-auto px-4 py-8">
      <button
        id="btn-theme"
        type="button"
        class="theme-toggle"
        aria-label="${themeState.ariaLabel}"
      >${themeState.icon}</button>
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title text-zinc-100"><span class="text-amber-400">⛒</span> Iron Letter</h1>
          <p class="cl-hero-sub text-zinc-400">Iron Letter ECIES-style P-256 profile · RSA-OAEP</p>
          <p class="cl-hero-desc text-zinc-300">Seals a message to a recipient's public key with a local ECIES-style P-256 profile and RSA-OAEP side by side, so you can compare their keys, ciphertexts, and timings live in WebCrypto.</p>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label text-amber-400">WHY IT MATTERS</span>
          <p class="cl-hero-why-text text-zinc-300">Public-key sealing lets anyone with the recipient’s authenticated public key send a private message. Elliptic-curve schemes can use smaller keys than RSA for comparable classical security. This lab times operations in your browser. Handshake latency also depends on the protocol, implementation and network.</p>
        </aside>
      </header>

      <div id="self-test-status">${renderSelfTest()}</div>

      <nav class="flex flex-wrap gap-1 mb-6 border-b border-zinc-800" role="tablist" aria-label="Encryption algorithms">
        ${renderTab("ecies", "ECIES-style P-256")}
        ${renderTab("rsa2048", "RSA-2048")}
        ${renderTab("rsa4096", "RSA-4096")}
        ${renderTab("compare", "Compare")}
        ${renderTab("suci", "5G identity")}
      </nav>

      <main id="main-content">
        <div id="tabpanel" role="tabpanel" aria-labelledby="tab-${currentTab}">
          ${currentTab === "compare" ? renderCompare() : currentTab === "suci" ? renderSuci() : renderAlgoPanel(currentTab)}
        </div>
      </main>

      <section id="further-reading" aria-labelledby="further-reading-title" class="mt-8 rounded-xl border border-zinc-700 bg-zinc-900 p-4 text-sm text-zinc-300">
        <h2 id="further-reading-title" class="mb-3 text-lg font-semibold text-zinc-100">Further reading</h2>
        <p class="mb-3">These sources define the key-derivation, key-wrapping and message-protection components used in the workbench.</p>
        <ul role="list" class="list-disc space-y-3 pl-5">
          <li role="listitem" data-paper-id="CL18604"><strong>ECIES-style key derivation.</strong> H. Krawczyk and P. Eronen. <cite>HMAC-based Extract-and-Expand Key Derivation Function (HKDF)</cite>. RFC 5869, RFC Editor, 2010. <a href="https://doi.org/10.17487/RFC5869" target="_blank" rel="noopener noreferrer" class="text-amber-300 underline [overflow-wrap:anywhere]">doi:10.17487/RFC5869</a>. Defines the extract-and-expand component used by the local profile.</li>
          <li role="listitem" data-paper-id="CL18904"><strong>RSA-OAEP key wrapping.</strong> K. Moriarty (ed.), B. Kaliski, J. Jonsson and A. Rusch. <cite>PKCS #1: RSA Cryptography Specifications Version 2.2</cite>. RFC 8017, RFC Editor, 2016. <a href="https://doi.org/10.17487/RFC8017" target="_blank" rel="noopener noreferrer" class="text-amber-300 underline [overflow-wrap:anywhere]">doi:10.17487/RFC8017</a>. Defines the RSA-OAEP encryption component used to wrap the content key.</li>
          <li role="listitem" data-paper-id="CL11469"><strong>AES-GCM message protection.</strong> M J Dworkin. <cite>Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC</cite>. NIST SP 800-38D, 2007. <a href="https://doi.org/10.6028/NIST.SP.800-38D" target="_blank" rel="noopener noreferrer" class="text-amber-300 underline [overflow-wrap:anywhere]">doi:10.6028/NIST.SP.800-38D</a>. Defines authenticated encryption with associated data for the payload-protection component.</li>
          <li role="listitem" data-reading-added="minimum-four" data-paper-id="CL18993"><strong>P-256 domain parameters.</strong> Lily Chen, Dustin Moody, Andrew Regenscheid, Angela Robinson, Karen Randall. Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters. NIST SP 800-186, 2023. <a href="https://doi.org/10.6028/NIST.SP.800-186" target="_blank" rel="noopener noreferrer">doi:10.6028/NIST.SP.800-186</a>. Defines the P-256 domain parameters used by the lab-local ECDH envelope. HKDF and GCM define separate key-derivation and authenticated-encryption components; the complete envelope remains a lab-local format.</li>
        </ul>
        <p class="mt-3">These component references do not standardize the lab's complete ECIES-style profile.</p>
      </section>

      <div aria-live="polite" aria-atomic="true" id="status-announcer" class="sr-only"></div>

      <footer class="mt-12 pt-6 border-t border-zinc-800 text-center">
        <button id="btn-how" class="text-xs text-zinc-400 hover:text-zinc-300 underline underline-offset-4 transition-colors">
          How It Works
        </button>
        <p class="text-xs text-zinc-400 mt-2">
          Cryptographic operations run locally in WebCrypto. The workbench lets you reveal classroom private keys.
        </p>
        <p class="text-xs text-zinc-400 mt-2">
          Related demos:
          <a href="https://systemslibrarian.github.io/crypto-lab-rsa-forge/" target="_blank" rel="noreferrer" class="underline underline-offset-4 hover:text-zinc-300 transition-colors">crypto-lab-rsa-forge</a> ·
          <a href="https://systemslibrarian.github.io/crypto-lab-envelope-kms/" target="_blank" rel="noreferrer" class="underline underline-offset-4 hover:text-zinc-300 transition-colors">crypto-lab-envelope-kms</a> ·
          <a href="https://systemslibrarian.github.io/crypto-lab-ibe-gate/" target="_blank" rel="noreferrer" class="underline underline-offset-4 hover:text-zinc-300 transition-colors">crypto-lab-ibe-gate</a> ·
          <a href="https://systemslibrarian.github.io/crypto-lab-elgamal-plain/" target="_blank" rel="noreferrer" class="underline underline-offset-4 hover:text-zinc-300 transition-colors">crypto-lab-elgamal-plain</a> ·
          <a href="https://systemslibrarian.github.io/crypto-lab-curve-lens/" target="_blank" rel="noreferrer" class="underline underline-offset-4 hover:text-zinc-300 transition-colors">crypto-lab-curve-lens</a>
        </p>
        <p class="text-zinc-400" style="font-size: 0.85rem; margin-top: 1.5rem;">
          Whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31
        </p>
      </footer>
    </div>

    ${renderHowItWorksModal()}
  `;

  bindEvents();
}

function renderPreservingInteraction() {
  const focusedId = document.activeElement?.id;
  const dialogOpen = document.querySelector("#modal-how[open]") !== null;
  render();
  if (dialogOpen) showHowDialog();
  if (focusedId) document.getElementById(focusedId)?.focus({ preventScroll: true });
}

function renderSelfTest(): string {
  if (!checkWebCrypto()) {
    return `<div class="text-sm text-red-400 text-center mb-4 p-3 border border-red-800 rounded-lg bg-red-950" role="alert">
    WebCrypto unavailable. This app requires a secure context (HTTPS or localhost).
  </div>`;
  }

  if (selfTestState.status === "running") {
    return `<div class="text-xs text-amber-400 text-center mb-4" role="status">${selfTestState.message}</div>`;
  }

  if (selfTestState.status === "passed") {
    return `<div class="text-xs text-emerald-500 text-center mb-4" role="status">${selfTestState.message}</div>`;
  }

  return `<div class="text-sm text-red-400 text-center mb-4 p-3 border border-red-800 rounded-lg bg-red-950" role="alert">
    ${escapeHtml(selfTestState.message)}
  </div>`;
}

function renderTab(id: Tab, label: string): string {
  const active = currentTab === id;
  return `<button
    id="tab-${id}"
    data-tab="${id}"
    role="tab"
    aria-selected="${active}"
    aria-controls="tabpanel"
    tabindex="${active ? "0" : "-1"}"
    class="min-h-[44px] px-4 py-2 text-sm font-medium transition-colors ${
      active
        ? "text-amber-400 border-b-2 border-amber-400 -mb-px"
        : "text-zinc-400 hover:text-zinc-200"
    }"
  >${label}</button>`;
}

function renderSuci(): string {
  const protectedMode = suci.scenario === "profile-a";
  const msinInvalid = suci.error === SUCI_MSIN_ERROR;
  return `
    <section class="space-y-5" aria-labelledby="suci-title">
      <div class="rounded-lg border border-zinc-700 bg-zinc-900 p-5">
        <h2 id="suci-title" class="text-xl font-semibold text-amber-300">5G subscriber identity concealment</h2>
        <p class="mt-2 text-sm text-zinc-200">A phone has a permanent subscriber identifier (SUPI). When an IMSI-based SUPI must be sent before authentication, a protected SUCI conceals its subscriber digits (MSIN) for the home network. The home network and routing fields stay visible.</p>
        <p class="mt-2 text-sm text-zinc-300">This is a separate 5G <strong>ECIES Profile A</strong> construction: X25519, ANSI X9.63 KDF, AES-128-CTR and an eight-byte HMAC tag. It does not use the P-256/HKDF/AES-GCM letter format in the other tab.</p>
      </div>

      <div class="rounded-lg border border-zinc-700 bg-zinc-900 p-5 space-y-4">
        <h3 class="text-lg font-semibold text-zinc-100">Build a conceptual SUCI</h3>
        <div class="grid gap-4 sm:grid-cols-2">
          <label class="block text-sm text-zinc-200" for="suci-msin">Synthetic subscriber digits (MSIN; example from Annex C.4.3.1)
            <input id="suci-msin" type="text" inputmode="numeric" autocomplete="off"
              aria-describedby="suci-msin-limit${msinInvalid ? " suci-error" : ""}" ${msinInvalid ? 'aria-invalid="true"' : ""}
              class="mt-2 block w-full rounded border border-zinc-500 bg-zinc-950 p-2 text-zinc-100"
              value="${escapeHtml(suci.msin)}" />
          </label>
          <label class="block text-sm text-zinc-200" for="suci-scenario">Situation
            <select id="suci-scenario" class="mt-2 block w-full rounded border border-zinc-500 bg-zinc-950 p-2 text-zinc-100">
              <option value="profile-a" ${protectedMode ? "selected" : ""}>Profile A (protected)</option>
              <option value="null" ${suci.scenario === "null" ? "selected" : ""}>Null scheme (no public key provisioned)</option>
              <option value="emergency" ${suci.scenario === "emergency" ? "selected" : ""}>Emergency identity response (null)</option>
            </select>
          </label>
        </div>
        <p id="suci-msin-limit" class="text-xs text-zinc-300">Enter 1–9 digits. This example uses a three-digit country code and a three-digit network code. A complete IMSI can have at most 15 digits.</p>
        <label class="inline-flex items-center gap-2 text-sm text-zinc-200" for="suci-tamper">
          <input id="suci-tamper" type="checkbox" ${suci.tamper ? "checked" : ""} ${!protectedMode ? "disabled" : ""} />
          Change one encrypted bit in transit (Profile A only)
        </label>
        <div><button id="suci-build" type="button" ${suciBusy ? 'aria-busy="true" aria-disabled="true"' : ""} class="rounded border border-amber-500 px-4 py-2 text-amber-200 hover:bg-amber-950">Generate and send</button></div>
        <p class="text-xs text-zinc-300">Use invented digits only. Each Profile A run creates a fresh ephemeral X25519 key. Values and the simulated home-network key stay in this browser session. Requires WebCrypto X25519 support.</p>
      </div>

      <div id="suci-transmission" class="rounded-lg border border-zinc-700 bg-zinc-900 p-5" role="status" aria-live="polite">
        ${renderSuciTransmission()}
      </div>

      <div class="rounded-lg border border-zinc-700 bg-zinc-900 p-5 text-sm text-zinc-200 space-y-2">
        <h3 class="text-lg font-semibold">The privacy boundary</h3>
        <p>Emergency registration uses the null scheme <em>when the phone receives an Identity Request</em>. The null scheme is also used if the home-network public key or allowed-scheme list is not provisioned. In both cases it provides no subscription-identifier confidentiality.</p>
        <p>Generate twice with the same invented digits to compare the ephemeral public keys. Two different outputs show what happened in these runs. Radio unlinkability also depends on the wider protocol and the information an observer can see. A protected SUCI still exposes the home network and routing indicator. Base station authentication is handled elsewhere in the protocol. This panel models IMSI-based fields, not a complete 5G NAS encoder, Profile B, operator provisioning, or the whole 5G authentication protocol.</p>
        <p>A fresh ephemeral key gives each new encryption fresh inputs. Replay protection and legacy-network fallback depend on the wider protocol. Privacy can also depend on whether network responses reveal information about a chosen subscriber identifier. These limits are discussed in <a href="https://doi.org/10.1109/TrustCom/BigDataSE.2018.00149" class="text-amber-300 underline">Khan, Dowling and Martin (2018), §3.2</a>.</p>
        <p>Profile A relies on X25519 for subscriber-identifier confidentiality. This is classical elliptic-curve protection and gives no post-quantum confidentiality guarantee. Quantum computers already exist. Fault tolerance keeps errors in check. Q-Day for this exchange would require enough capacity and speed to compromise it at real key sizes. Its standardized 64-bit tag limits the protection against guessed tags, regardless of the longer HMAC key.</p>
        <p>Primary source: <a href="${SUCI_SPEC}" target="_blank" rel="noopener noreferrer" class="text-amber-300 underline">ETSI TS 133 501 V19.7.0 (August 2026), §6.12.2 and Annex C</a>. The fixed test in this repository checks Annex C.4.3.1's official Profile A values.</p>
      </div>
    </section>
  `;
}

function renderSuciTransmission(): string {
  const protectedMode = suci.scenario === "profile-a";
  const result = suci.result;
  const placeholder = pendingSuciRunId === suciRunId
    ? "Generating a new scheme output…"
    : "Generate to see the actual bytes.";
  return `
        <h3 class="text-lg font-semibold text-zinc-100">What travels and what the home network sees</h3>
        <dl class="suci-fields mt-3">
          <dt>SUPI type</dt><dd>IMSI — clear</dd>
          <dt>Home network identifier</dt><dd>274012 (MCC 274, MNC 012) — clear</dd>
          <dt>Routing indicator</dt><dd>0000 — clear, illustrative value</dd>
          <dt>Protection scheme</dt><dd>${protectedMode ? "1 (Profile A)" : "0 (null)"} — clear</dd>
          <dt>Home network key identifier</dt><dd>${protectedMode ? "illustrative 01" : "default for null scheme"} — clear</dd>
          <dt>Scheme output</dt><dd id="suci-fields-output" class="suci-bytes">${result ? escapeHtml(result.schemeOutput) : suci.error ? "No scheme output generated." : placeholder}</dd>
        </dl>
        ${suci.error ? `<p id="suci-error" class="mt-3 text-red-300">${escapeHtml(suci.error)}</p>` : ""}
        ${result ? `<div id="suci-last-run">
          <p id="suci-output-size" class="mt-3 text-sm text-zinc-200">${protectedMode
            ? `Scheme output: ${result.schemeOutput.length / 2} bytes (32-byte ephemeral public key, ${result.ciphertext.length / 2} encrypted MSIN ${result.ciphertext.length === 2 ? "byte" : "bytes"}, 8-byte MAC). The clear fields above are separate.`
            : `Scheme output: ${result.schemeOutput.length / 2} packed MSIN ${result.schemeOutput.length === 2 ? "byte" : "bytes"} in the clear. The clear fields above are separate.`
          }</p>
          ${protectedMode ? `<div class="mt-4 text-xs text-zinc-200 space-y-2">
            <p><strong>Ephemeral public key:</strong> <span id="suci-ephemeral-key" class="suci-bytes">${result.ephemeral}</span></p>
            <p><strong>Encrypted MSIN bytes:</strong> <span class="suci-bytes">${result.ciphertext}</span></p>
            <p><strong>8-byte MAC:</strong> <span class="suci-bytes">${result.mac}</span></p>
          </div>` : `<p class="mt-3 text-amber-200">The null scheme copies packed MSIN bytes into the output. A nearby observer can read the subscriber digits.</p>`}
          <p class="mt-4 ${result.rejected ? "text-red-300" : "text-emerald-300"}">
            ${result.rejected ? "Home network: MAC check failed; altered output rejected before deconcealment." : `Home network recovered MSIN: <strong>${escapeHtml(result.recovered)}</strong>.`}
          </p>
        </div>` : ""}
  `;
}

function clearSuciResult(placeholder: string): void {
  suci.error = "";
  suci.result = null;
  const digits = document.getElementById("suci-msin");
  digits?.removeAttribute("aria-invalid");
  digits?.setAttribute("aria-describedby", "suci-msin-limit");
  document.getElementById("suci-last-run")?.remove();
  document.getElementById("suci-error")?.remove();
  const output = document.getElementById("suci-fields-output");
  if (output) output.textContent = placeholder;
}

async function runSuci(): Promise<void> {
  const runId = ++suciRunId;
  pendingSuciRunId = runId;
  const { msin, scenario, tamper } = suci;
  clearSuciResult("Generating a new scheme output…");
  try {
    if (!/^[0-9]{1,9}$/.test(msin)) {
      throw new Error(SUCI_MSIN_ERROR);
    }
    const packed = packMsin(msin);
    if (scenario !== "profile-a") {
      // Annex C.2: null-scheme output is the unmodified scheme-input.
      suci.result = {
        schemeOutput: hex(packed), ephemeral: "", ciphertext: "", mac: "",
        recovered: unpackMsin(packed), rejected: false,
      };
    } else {
      const home = suci.home ?? await generateHomeNetworkKeys();
      suci.home ??= home;
      const sealed = await sealProfileA(home.publicKey, msin);
      const received = sealed.schemeOutput.slice();
      if (tamper) received[32] = received[32]! ^ 1;
      let recovered = "";
      let rejected = false;
      try {
        recovered = await openProfileA(home.privateKey, received);
      } catch (error) {
        if (!tamper || !(error instanceof Error) || !error.message.includes("MAC mismatch")) throw error;
        rejected = true;
      }
      if (runId !== suciRunId) return;
      suci.result = {
        schemeOutput: hex(received), ephemeral: hex(sealed.ephemeralPublic),
        ciphertext: hex(received.slice(32, -8)), mac: hex(sealed.mac),
        recovered, rejected,
      };
    }
  } catch (error) {
    if (runId !== suciRunId) return;
    suci.error = error instanceof Error ? error.message : "Could not run the SUCI demonstration.";
  } finally {
    pendingSuciRunId = null;
  }
  const transmission = document.getElementById("suci-transmission");
  if (transmission) transmission.innerHTML = renderSuciTransmission();
  if (suci.error === SUCI_MSIN_ERROR) {
    const digits = document.getElementById("suci-msin");
    digits?.setAttribute("aria-invalid", "true");
    digits?.setAttribute("aria-describedby", "suci-msin-limit suci-error");
    digits?.focus();
  }
}

// ── Teaching helpers: glossary, hex, byte-layout strip ───────────────

// Inline glossary: dotted-underline term with an accessible <abbr>-style
// tooltip. `title` gives the native hover/focus tooltip and aria-label gives
// screen-reader users the same definition. Kept short so newcomers get an
// on-ramp for jargon without leaving the page.
const GLOSSARY: Record<string, string> = {
  ECIES:
    "Elliptic Curve Integrated Encryption Scheme: a family of hybrid profiles combining ECDH, key derivation and symmetric encryption. The P-256 workbench uses a lab-local profile.",
  ECDH:
    "Elliptic-Curve Diffie–Hellman: mixes one side's private key with the other side's public key. Both parties independently arrive at the SAME shared secret.",
  HKDF:
    "HMAC-based Key Derivation Function: extracts from input key material and expands to the requested key length using context information.",
  ephemeral:
    "A fresh keypair used for one seal. The envelope carries its public key. The private key stays local to the sealing operation. Web Crypto gives this lesson no guarantee that the browser erases the key material from memory.",
  OAEP:
    "Optimal Asymmetric Encryption Padding: a randomized encoding used before applying RSA. This workbench uses it to wrap a fresh AES key.",
  SPKI:
    "SubjectPublicKeyInfo: the standard DER byte format WebCrypto exports a public key in.",
  "uncompressed point":
    "The raw P-256 encoding used here is 65 bytes: 04, followed by the 32-byte x and y coordinates. SPKI is a separate structure that wraps the point with algorithm information.",
  PKCS8:
    "PKCS#8: the standard DER byte format WebCrypto exports a private key in.",
  "AES-GCM":
    "AES in Galois/Counter Mode: authenticated encryption. The 16-byte tag verifies integrity — decryption with the wrong key fails loudly instead of returning garbage.",
  base64url:
    "URL-safe Base64 text encoding of raw bytes (uses - and _ instead of + and /, no padding). Just a way to print binary keys/ciphertext as ASCII.",
  ECDSA:
    "Elliptic Curve Digital Signature Algorithm. Verification checks the signed bytes against a particular public key. To identify the signer, first obtain a trusted binding between that verification key and the signer.",
  PKI:
    "Public Key Infrastructure: the system of certificate authorities and certificates that binds a public key to an identity, so you can check a key belongs to who it claims.",
};

function glossaryId(term: string): string {
  return "gloss-" + term.replace(/[^A-Za-z0-9]/g, "-").toLowerCase();
}

// Every glossary reference carries its definition in a visually-hidden span that
// `aria-describedby` points at, and several terms are used more than once on a
// page — "base64url" appears in the seal label and again in the open label,
// "AES-GCM" three times. A per-term id therefore produced DUPLICATE ids, which
// makes `aria-describedby` ambiguous: the spec says the first match wins, but
// axe cannot decide which node it resolves to and files the whole thing under
// `incomplete`, where a violations-only gate never looks. It was 152 findings
// across the drive. A monotonic suffix makes each reference its own node.
let glossaryInstance = 0;

// Renders a dotted-underline term whose definition is available on hover
// (title) and to assistive tech (aria-describedby → a visually-hidden node).
function term(t: string, display?: string): string {
  const def = GLOSSARY[t];
  const label = display ?? t;
  if (!def) return escapeHtml(label);
  const id = `${glossaryId(t)}-${++glossaryInstance}`;
  return `<span class="gloss-term" tabindex="0" role="note" title="${escapeHtml(def)}" aria-describedby="${id}">${escapeHtml(label)}<span id="${id}" class="sr-only">${escapeHtml(def)}</span></span>`;
}

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

// A labelled, color-coded byte-layout strip mapping the envelope structure onto
// Segment widths show byte shares. The legend carries the exact counts.
interface ByteSeg {
  label: string;
  bytes: number;
  cls: string; // background utility class (has AA-contrast dark text)
  desc: string; // tooltip
}

function renderByteStrip(segs: ByteSeg[], caption: string): string {
  const total = segs.reduce((n, s) => n + s.bytes, 0);
  const bars = segs
    .map((seg) =>
      `<div class="byte-seg ${seg.cls}" style="flex:0 0 ${(seg.bytes / total) * 100}%" title="${escapeHtml(seg.desc)}"></div>`
    )
    .join("");
  const legend = segs
    .map(
      (seg) =>
        `<li class="flex items-center gap-1.5"><span class="byte-swatch ${seg.cls}" aria-hidden="true"></span>${escapeHtml(seg.label)} — ${seg.bytes} bytes</li>`
    )
    .join("");
  return `
    <div class="mt-3" role="group" aria-label="${escapeHtml(caption)}">
      <div class="byte-strip flex w-full rounded-lg overflow-hidden border border-zinc-500" aria-hidden="true">${bars}</div>
      <ul class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-zinc-400">${legend}</ul>
    </div>`;
}

function renderCiphertextLayout(algo: "ecies" | "rsa2048" | "rsa4096"): string {
  const s = state[algo];
  if (!s.ciphertext) return "";
  if (algo === "ecies") {
    const env = ecies.deserializeEnvelope(s.ciphertext);
    return renderByteStrip(
      [
        { label: "Version and suite header", bytes: ecies.ECIES_HEADER_BYTES, cls: "seg-eph", desc: "The four bytes 49 4c 02 01 identify the lab format, version 2, and the P-256 suite." },
        { label: "Ephemeral public key", bytes: env.ephemeralPub.length, cls: "seg-eph", desc: "The sender's throwaway (ephemeral) P-256 public key, 65 bytes. The recipient combines it with their private key to re-derive the shared secret." },
        { label: "IV / nonce", bytes: env.iv.length, cls: "seg-iv", desc: "The 12-byte AES-GCM initialization vector (nonce). Random per message; not secret." },
        { label: "Ciphertext + tag", bytes: env.ciphertext.length, cls: "seg-ct", desc: "The AES-256-GCM encrypted message plus its 16-byte authentication tag." },
      ],
      "ECIES envelope byte layout: version and suite header, ephemeral public key, IV, ciphertext and tag"
    );
  }
  const keySize = algo === "rsa2048" ? 2048 : 4096;
  const env = rsa.deserializeEnvelope(s.ciphertext, keySize as rsa.RsaKeySize);
  return renderByteStrip(
    [
      { label: "Wrapped AES key", bytes: env.wrappedKey.length, cls: "seg-eph", desc: `The random AES-256 key, RSA-OAEP-encrypted to the recipient. Its size equals the RSA modulus: ${keySize / 8} bytes. This is why RSA ciphertext carries a big fixed overhead.` },
      { label: "IV / nonce", bytes: env.iv.length, cls: "seg-iv", desc: "The 12-byte AES-GCM initialization vector (nonce). Random per message; not secret." },
      { label: "Ciphertext + tag", bytes: env.ciphertext.length, cls: "seg-ct", desc: "The AES-256-GCM encrypted message plus its 16-byte authentication tag." },
    ],
    "RSA hybrid envelope byte layout: wrapped AES key, IV, ciphertext and tag"
  );
}

// The ECDH convergence panel — the "aha" of asymmetry made observable.
// Shows the sender computing (ephemeral private × Bob public) and the receiver
// computing (Bob private × ephemeral public), both landing on the SAME 32-byte
// secret, which then flows through HKDF into the AES key. All bytes are REAL.
function renderEcdhPanel(algo: "ecies" | "rsa2048" | "rsa4096"): string {
  if (algo !== "ecies") return "";
  const demo = state.ecies.ecdhDemo;
  if (!demo) return "";
  const senderHex = toHex(demo.senderSecret);
  const receiverHex = toHex(demo.receiverSecret);
  // Highlight the shared secret as fixed-width hex so a learner can eyeball that
  // both columns are byte-for-byte identical. `.ecdh-*` classes carry their own
  // theme-safe colors (they don't rely on Tailwind zinc classes that flip).
  const secretRow = (hex: string, label: string) =>
    `<div class="ecdh-secret" tabindex="0" role="region" aria-label="${label}">${hex.replace(/(.{2})/g, '<span class="ecdh-byte">$1</span>')}</div>`;

  return `
    <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
      <h2 class="text-lg font-semibold text-zinc-200 mb-1"><span aria-hidden="true">🤝</span> Sample ${term("ECDH")} with Bob’s generated key</h2>
      <p class="text-xs text-zinc-400 mb-4">
        The sender uses a sample ephemeral key and Bob’s generated public key. Bob combines his private key with the sample ephemeral public key. They derive the same 32 bytes locally.
      </p>
      <div class="grid md:grid-cols-2 gap-4">
        <div class="ecdh-card ecdh-alice">
          <h3 class="ecdh-card-title ecdh-alice-title">Alice (sender) computes</h3>
          <p class="ecdh-formula">
            <span class="ecdh-eph">${term("ephemeral", "ephemeral")} private</span>
            <span aria-hidden="true">×</span><span class="sr-only">times</span>
            <span class="ecdh-recip">Bob public</span>
          </p>
          ${secretRow(senderHex, "Shared secret Alice derived, 32 bytes as hex")}
        </div>
        <div class="ecdh-card ecdh-bob">
          <h3 class="ecdh-card-title ecdh-bob-title">Bob (recipient) computes</h3>
          <p class="ecdh-formula">
            <span class="ecdh-recip">Bob private</span>
            <span aria-hidden="true">×</span><span class="sr-only">times</span>
            <span class="ecdh-eph">ephemeral public</span>
          </p>
          ${secretRow(receiverHex, "Shared secret Bob derived, 32 bytes as hex")}
        </div>
      </div>
      <div class="text-center my-3" aria-hidden="true">
        <span class="ecdh-arrow">↓</span>
      </div>
      <div class="ecdh-result ${demo.secretsMatch ? "ecdh-result-ok" : "ecdh-result-bad"}">
        <p class="ecdh-result-head">
          ${demo.secretsMatch ? "✓ Both sides derived the SAME 32 bytes" : "✗ Secrets differ (unexpected!)"}
        </p>
        <p class="text-xs text-zinc-400 mt-1">
          The shared secret and v2 context (header and both public keys) feed ${term("HKDF")} → a 256-bit AES key:
        </p>
        <div class="ecdh-aeskey" tabindex="0" role="region" aria-label="AES-256 key derived by HKDF from the shared secret">${toHex(demo.aesKey)}</div>
      </div>
      <p class="text-xs text-zinc-400 mt-3">
        This is a separate key-generation sample. Each letter uses a fresh ephemeral key and the recipient key entered when sealing. The letter’s derived key stays unextractable. The sample key is exported for display.
      </p>
    </section>
  `;
}

// ── The active man-in-the-middle exhibit ─────────────────────────────
// Everything rendered here comes from `runMitm()`: real ECDH derivations, real
// AES-GCM opens, real ECDSA verifications on freshly generated P-256 keys.
// Nothing is a drawing of an attack; it is the attack's output.

function renderMitmPanel(algo: "ecies" | "rsa2048" | "rsa4096"): string {
  if (algo !== "ecies") return "";
  const run = mitm.run;

  const controls = `
    <div class="space-y-3">
      <div>
        <label for="mitm-message" class="text-xs text-zinc-400 block mb-1">Alice's letter (she believes she is sealing it to Bob)</label>
        <textarea id="mitm-message" rows="2"
          class="w-full bg-zinc-950 border border-zinc-500 text-zinc-200 text-sm rounded-lg p-3 focus:outline-2 focus:outline-amber-400 focus:border-amber-400 resize-y"
        >${escapeHtml(mitm.message)}</textarea>
      </div>
      <div class="flex items-center gap-2">
        <input id="mitm-tamper" type="checkbox" ${mitm.tamper ? "checked" : ""}
          class="w-4 h-4 accent-amber-500 focus:outline-2 focus:outline-amber-400 focus:outline-offset-2" />
        <label for="mitm-tamper" class="text-xs text-zinc-300">Eve rewrites the letter before relaying it (active, not just eavesdropping)</label>
      </div>
      <div class="flex flex-wrap gap-2">
        <button id="btn-mitm-unauth" class="min-h-[44px] px-4 py-2 rounded-lg bg-red-800 border border-red-500 text-white font-medium text-sm hover:bg-red-700 transition-colors focus:outline-2 focus:outline-red-400 focus:outline-offset-2">
          Mount the attack — unauthenticated
        </button>
        <button id="btn-mitm-auth" class="min-h-[44px] px-4 py-2 rounded-lg bg-emerald-600 text-zinc-950 font-medium text-sm hover:bg-emerald-500 transition-colors focus:outline-2 focus:outline-emerald-400 focus:outline-offset-2">
          Same attack — Alice verifies the signed key
        </button>
      </div>
    </div>
  `;

  return `
    <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
      <h2 class="text-lg font-semibold text-zinc-200 mb-1"><span aria-hidden="true">🕵</span> Mount the attack: Eve on the wire</h2>
      <p class="text-xs text-zinc-400 mb-3">
        The wrong-key button above shows Eve failing <em>passively</em>. But encryption alone never tells Alice
        <em>whose</em> public key she just received. Let Eve hand Alice her own key instead of Bob's and run it:
        Alice's letter is sealed to Eve, Eve opens it for real, re-seals to Bob, and both ends see an ordinary exchange.
        Then run the same attack against a channel where Bob's key arrives <em>signed</em> by his long-term
        ${term("ECDSA", "ECDSA")} identity key.
      </p>
      ${controls}
      <div id="mitm-result" aria-live="polite" class="mt-4">
        ${run ? renderMitmRun(run) : `<p class="text-xs text-zinc-400">Run either variant to populate this panel with that run's real bytes.</p>`}
      </div>
      <p class="text-xs text-zinc-400 mt-3">
        Each run generates fresh P-256 keypairs for Bob and Eve plus long-term ECDSA identity keys, then performs the real
        derivations, seals, opens and signature verifications shown above. Alice is assumed to already know Bob's
        <em>identity</em> public key out of band — that assumption is the trust anchor the whole authenticated path rests on,
        and it is what a trusted ${term("PKI", "PKI")} or a fingerprint comparison over an authenticated channel can provide.
      </p>
    </section>
  `;
}

function keyChip(bytes: Uint8Array): string {
  // First 8 bytes are enough to see at a glance that two keys differ.
  return `${toHex(bytes.slice(0, 8))}…`;
}

function renderMitmRun(run: MitmRun): string {
  const wire = `
    <div class="mitm-step">
      <h3 class="mitm-step-title">1 · What arrived on the wire</h3>
      <dl class="mitm-kv">
        <dt>Bob's genuine ECDH key</dt><dd class="mitm-mono">${keyChip(run.bobPub)}</dd>
        <dt>Key Alice received</dt><dd class="mitm-mono ${run.keySubstituted ? "mitm-bad" : "mitm-ok"}">${keyChip(run.offeredPub)}${run.keySubstituted ? " — SUBSTITUTED by Eve" : " — unmodified"}</dd>
      </dl>
    </div>
  `;

  const sig = `
    <div class="mitm-step">
      <h3 class="mitm-step-title">2 · The authentication step</h3>
      <dl class="mitm-kv">
        <dt>Did Alice check the signature?</dt>
        <dd class="${run.signatureChecked ? "mitm-ok" : "mitm-bad"}">${run.signatureChecked ? "Yes — signed-key channel" : "No — the key was accepted on sight"}</dd>
        <dt>ECDSA verify of the offered key against Bob's identity key</dt>
        <dd class="${run.signatureWouldVerify ? "mitm-ok" : "mitm-bad"}">${run.signatureWouldVerify ? "VALID" : "INVALID"}${run.signatureChecked ? "" : " — computed here, but Alice never ran it"}</dd>
        <dt>Control: same check over Bob's genuine signed key</dt>
        <dd class="${run.genuineKeyVerifies ? "mitm-ok" : "mitm-bad"}">${run.genuineKeyVerifies ? "VALID" : "INVALID"}</dd>
      </dl>
    </div>
  `;

  if (run.aborted) {
    return `
      ${wire}
      ${sig}
      <div class="ecdh-result ecdh-result-ok mt-3">
        <p class="ecdh-result-head" id="mitm-verdict">✓ Attack defeated — Alice aborted before sealing</p>
        <p class="text-xs text-zinc-400 mt-1">${escapeHtml(run.abortReason ?? "")}</p>
        <p class="text-xs text-zinc-400 mt-2">
          Eve recovered: <span class="mitm-mono mitm-ok">nothing</span>. Bob received: <span class="mitm-mono mitm-ok">nothing</span>.
          The control line above proves the check is not simply rejecting everything: over Bob's genuine key it returns VALID.
        </p>
      </div>
    `;
  }

  const secretRow = (bytes: Uint8Array, label: string, ok: boolean, id: string) =>
    `<div id="${id}" class="ecdh-secret ${ok ? "" : "mitm-secret-bad"}" tabindex="0" role="region" aria-label="${label}">${toHex(bytes)}</div>`;

  const match = run.secretsMatch === true;

  return `
    ${wire}
    ${sig}
    <div class="mitm-step">
      <h3 class="mitm-step-title">3 · The secret each side thinks it shares with the other</h3>
      <div class="grid md:grid-cols-2 gap-4">
        <div class="ecdh-card ecdh-alice">
          <h4 class="ecdh-card-title ecdh-alice-title">Alice derived</h4>
          <p class="ecdh-formula"><span class="ecdh-eph">ephemeral private</span> <span aria-hidden="true">×</span><span class="sr-only">times</span> <span class="ecdh-recip">the key she was handed</span></p>
          ${run.aliceSecret ? secretRow(run.aliceSecret, "Shared secret Alice derived, 32 bytes as hex", match, "mitm-alice-secret") : ""}
        </div>
        <div class="ecdh-card ecdh-bob">
          <h4 class="ecdh-card-title ecdh-bob-title">Bob would derive</h4>
          <p class="ecdh-formula"><span class="ecdh-recip">Bob private</span> <span aria-hidden="true">×</span><span class="sr-only">times</span> <span class="ecdh-eph">ephemeral public from Alice's envelope</span></p>
          ${run.bobSecret ? secretRow(run.bobSecret, "Shared secret Bob would derive, 32 bytes as hex", match, "mitm-bob-secret") : ""}
        </div>
      </div>
      <div class="ecdh-result ${match ? "ecdh-result-ok" : "ecdh-result-bad"} mt-3">
        <p class="ecdh-result-head" id="mitm-verdict">${
          match
            ? "✓ Secrets match — Alice and Bob really are talking to each other"
            : "✗ Secrets DIFFER — Alice is sharing a secret with Eve, not Bob"
        }</p>
        <p class="text-xs text-zinc-400 mt-1">
          Byte-compared from this run. Neither Alice nor Bob can see this comparison: Alice never learns Bob's number, and Bob
          never sees the envelope Alice actually produced.
        </p>
      </div>
    </div>
    <div class="mitm-step">
      <h3 class="mitm-step-title">4 · What each party ended up with</h3>
      <dl class="mitm-kv">
        <dt>Alice sent</dt><dd class="mitm-quote">${escapeHtml(run.originalMessage)}</dd>
        <dt>Bob could open Alice's own envelope?</dt>
        <dd class="${run.bobCanOpenAliceEnvelope ? "mitm-ok" : "mitm-bad"}">${run.bobCanOpenAliceEnvelope ? "Yes" : "No — real AES-GCM tag failure; the letter was not addressed to him"}</dd>
        <dt>Eve decrypted</dt>
        <dd class="${run.eveRecovered === null ? "mitm-ok" : "mitm-bad"} mitm-quote" id="mitm-eve-read">${
          run.eveRecovered === null
            ? "nothing — her key could not open it"
            : escapeHtml(run.eveRecovered)
        }</dd>
        <dt>Bob read</dt>
        <dd class="${run.bobSawAlteredText ? "mitm-bad" : ""} mitm-quote" id="mitm-bob-read">${
          run.bobReceived === null ? "nothing arrived he could open" : escapeHtml(run.bobReceived)
        }</dd>
      </dl>
      ${
        run.eveRecovered !== null
          ? `<p class="text-xs text-zinc-400 mt-2">
               Eve re-sealed ${run.bobSawAlteredText ? "<strong>her own text</strong>" : "the letter verbatim"} to Bob's genuine key, so Bob's
               decryption succeeded and his authentication tag verified. Every cryptographic check on Bob's side passed. The only thing
               that was ever wrong was <em>whose key Alice trusted</em> — which is why the signature check in step 2, and not the encryption,
               is what stops this.
             </p>`
          : ""
      }
    </div>
  `;
}

function renderAlgoPanel(algo: "ecies" | "rsa2048" | "rsa4096"): string {
  const s = state[algo];
  const m = s.metrics;
  // TWO-PARTY DEFAULT: seal to BOB (someone else), not yourself. A deep-linked
  // recipient key still takes precedence (share-URL flow). Falling back to Bob's
  // key — never your own — forces the learner to grapple with "I encrypt to
  // SOMEONE ELSE's public key", which is the entire meaning of asymmetry.
  const recipientPublicKey = s.recipientB64 ?? s.bob.publicKeyB64;
  const invalidSealFields = s.sealStatus?.invalidFields ?? [];
  const recipientInvalid = invalidSealFields.includes("seal-recipient-pk");
  const messageInvalid = invalidSealFields.includes("seal-message");
  const publicKeyFormat = () => algo === "ecies" ? term("uncompressed point") : term("SPKI");
  const algoLabel =
    algo === "ecies" ? "ECIES P-256" : algo === "rsa2048" ? "RSA-2048" : "RSA-4096";

  return `
    <div class="space-y-6">
      <!-- Two-party primer -->
      <section class="bg-zinc-900 rounded-xl p-5 border border-zinc-800">
        <p class="text-sm text-zinc-300">
          In the default exercise, <span class="font-semibold text-sky-300">Alice</span> sends a private letter to
          <span class="font-semibold text-emerald-300">Bob</span>. She uses
          <span class="text-emerald-300">Bob's <em>public</em> key</span> to seal the letter.
          In the receiver workbench, <span class="text-emerald-300">Bob's <em>private</em> key</span>
          lets him obtain the AES content key that decrypts the letter.
          Try the unrelated key of <span class="text-violet-300">Eve</span>, the eavesdropper, to see the open fail.
        </p>
        <p class="text-xs text-zinc-400 mt-2">
          Generate keys below to give each party a real ${algoLabel} keypair.
        </p>
      </section>

      <!-- Keygen Panel -->
      <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
        <h2 class="text-lg font-semibold text-zinc-200 mb-4"><span aria-hidden="true">🔑</span> Key Generation</h2>
        <button id="btn-keygen" ${s.keygenBusy ? 'aria-busy="true" aria-disabled="true"' : ''} class="min-h-[44px] px-4 py-2 rounded-lg bg-amber-500 border border-amber-700 text-zinc-950 font-medium text-sm hover:bg-amber-400 transition-colors focus:outline-2 focus:outline-amber-400 focus:outline-offset-2">
          ${s.keygenBusy ? "Generating classroom keypairs…" : `Generate ${algoLabel} keypairs for Alice, Bob & Eve`}
        </button>
        ${s.keygenError ? `<p id="keygen-error" class="mt-2 text-sm text-red-300">${escapeHtml(s.keygenError)}</p>` : ""}
        ${
          s.publicKeyB64
            ? `
          <div class="mt-4 space-y-3">
            <div>
              <div class="text-xs text-zinc-400 block mb-1"><span class="text-emerald-300 font-semibold">Bob's</span> Public Key (${m.publicKeySizeBytes} bytes, ${publicKeyFormat()}) — the default recipient key</div>
              <div class="font-mono text-xs text-emerald-400 bg-zinc-950 p-3 rounded-lg break-all max-h-24 overflow-y-auto" tabindex="0" role="region" aria-label="Bob's public key value">${escapeHtml(s.bob.publicKeyB64)}</div>
            </div>
            <div>
              <div class="text-xs text-zinc-400 block mb-1"><span class="text-sky-300 font-semibold">Alice's</span> Public Key (${m.publicKeySizeBytes} bytes, ${publicKeyFormat()}) — ${m.keygenTimeMs.toFixed(1)}ms keygen</div>
              <div class="font-mono text-xs text-emerald-400 bg-zinc-950 p-3 rounded-lg break-all max-h-24 overflow-y-auto" tabindex="0" role="region" aria-label="Alice's public key value">${escapeHtml(s.publicKeyB64)}</div>
            </div>
            <div>
              <div class="text-xs text-zinc-400 block mb-1"><span class="text-sky-300 font-semibold">Alice's</span> Private Key (${m.privateKeySizeBytes} bytes, ${term("PKCS8")})</div>
              <details>
                <summary class="min-h-[44px] flex items-center text-xs text-zinc-400 cursor-pointer hover:text-zinc-300">Reveal private key</summary>
                <p class="text-xs text-zinc-300">This exportable classroom key is held in the browser. The clipboard, URLs and logs can retain copies. Browser scripts and extensions can also expose it.</p>
                <div class="font-mono text-xs text-red-400 bg-zinc-950 p-3 rounded-lg break-all mt-1 max-h-24 overflow-y-auto" tabindex="0" role="region" aria-label="Alice's private key value">${escapeHtml(s.privateKeyB64)}</div>
              </details>
            </div>
            <!-- Share URL -->
            <p id="share-key-scope" class="text-xs text-zinc-300">The share URL and QR code carry Alice’s public key and the selected algorithm. Confirm the key owner separately before using a shared key.</p>
            <div class="flex gap-2 items-center">
              <button id="btn-copy-url" aria-describedby="share-key-scope" class="min-h-[44px] min-w-[44px] px-3 py-2 text-xs rounded-lg bg-zinc-800 border border-zinc-500 text-zinc-300 hover:bg-zinc-700 transition-colors focus:outline-2 focus:outline-amber-400 focus:outline-offset-2">
                <span aria-hidden="true">📋</span> Copy share URL
              </button>
              <button id="btn-qr" aria-controls="qr-container" aria-expanded="false" aria-describedby="share-key-scope" class="min-h-[44px] min-w-[44px] px-3 py-2 text-xs rounded-lg bg-zinc-800 border border-zinc-500 text-zinc-300 hover:bg-zinc-700 transition-colors focus:outline-2 focus:outline-amber-400 focus:outline-offset-2">
                <span aria-hidden="true">📱</span> QR Code
              </button>
            </div>
            <p id="share-copy-status" role="status" class="text-xs text-zinc-300"></p>
            <div id="qr-container" class="${qrVisible[algo] ? '' : 'hidden'} mt-2"></div>
          </div>
        `
            : ""
        }
      </section>

      <!-- Seal Panel -->
      <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
        <h2 class="text-lg font-semibold text-zinc-200 mb-1"><span aria-hidden="true">📨</span> Seal (Encrypt) — Alice</h2>
        <p id="seal-recipient-scope" class="text-xs text-zinc-400 mb-4">The workbench uses Bob’s classroom public key by default. A share link can fill in a different key. Confirm who owns the key shown using a trusted source before sealing. To open the result, use the matching private key.</p>
        <div class="space-y-3">
          <div>
            <label for="seal-recipient-pk" class="text-xs text-zinc-400 block mb-1">Recipient Public Key (${publicKeyFormat()}, ${term("base64url")})</label>
            <input id="seal-recipient-pk" type="text" aria-describedby="seal-recipient-scope${recipientInvalid ? " seal-error" : ""}"
              ${recipientInvalid ? 'aria-invalid="true"' : ""} value="${escapeHtml(recipientPublicKey)}"
              class="w-full bg-zinc-950 border border-zinc-500 text-zinc-200 text-xs font-mono rounded-lg p-3 focus:outline-2 focus:outline-amber-400 focus:border-amber-400"
              placeholder="Paste recipient's public key..."
            />
          </div>
          <div>
            <label for="seal-message" class="text-xs text-zinc-400 block mb-1">Message</label>
            <textarea id="seal-message" rows="3"
              ${messageInvalid ? 'aria-invalid="true" aria-describedby="seal-error"' : ""}
              class="w-full bg-zinc-950 border border-zinc-500 text-zinc-200 text-sm rounded-lg p-3 focus:outline-2 focus:outline-amber-400 focus:border-amber-400 resize-y"
              placeholder="Type your secret message..."
            >
${escapeHtml(s.sealDraft)}</textarea>
          </div>
          <!-- emerald-600 + near-black text, not emerald-700 + white. Two
               constraints pull in opposite directions and only a narrow band
               satisfies both: 1.4.3 needs the label to clear 4.5:1 on the fill,
               and 1.4.11 needs the fill itself to clear 3:1 on BOTH panels — the
               dark zinc-900 card and the light zinc-100 one. White on
               emerald-700 was 5.36:1 at rest but 3.65:1 under the pointer,
               because the hover utility lightens the fill; near-black on
               emerald-700 fixed the hover and broke the rest at 3.71:1. Moving
               the resting fill to emerald-600 (relative luminance 0.238, inside
               the 0.190-0.263 window the two rules leave) satisfies rest, hover
               and both themes at once. -->
          <button id="btn-seal"
            ${s.sealBusy ? 'aria-busy="true" aria-disabled="true"' : ""}
            class="aria-busy:cursor-progress min-h-[44px] px-4 py-2 rounded-lg bg-emerald-600 text-zinc-950 font-medium text-sm hover:bg-emerald-500 transition-colors focus:outline-2 focus:outline-emerald-400 focus:outline-offset-2">
            Seal Letter
          </button>
          ${
            s.sealStatus?.kind === "error"
              ? `<div id="seal-error" class="text-xs text-red-400 bg-zinc-950 p-3 rounded-lg border border-red-800" role="alert">${escapeHtml(s.sealStatus.text)}</div>`
              : ""
          }
          ${
            s.ciphertext
              ? `
            <div id="seal-output" class="mt-3">
              <div class="flex items-center justify-between mb-1">
                <div class="text-xs text-zinc-400">Last successful seal (${m.ciphertextSizeBytes} binary envelope bytes) — ${m.encryptTimeMs.toFixed(1)}ms</div>
                <button id="btn-copy-ct" aria-label="Copy ciphertext to clipboard"${algo === "ecies" ? "" : ' aria-describedby="rsa-envelope-scope"'} class="min-h-[44px] min-w-[44px] px-3 py-2 text-xs rounded-lg bg-zinc-800 border border-zinc-500 text-zinc-300 hover:bg-zinc-700 transition-colors focus:outline-2 focus:outline-amber-400 focus:outline-offset-2">
                  <span aria-hidden="true">📋</span> Copy
                </button>
              </div>
              <p class="text-xs text-zinc-400 mb-1">What is actually inside a sealed letter — mapped onto the real bytes:</p>
              ${algo === "ecies" ? "" : `<p id="rsa-envelope-scope" class="text-xs text-zinc-300 mb-2">This classroom envelope uses Iron Letter’s own byte layout. It carries no version or suite identifier. Open it with the matching RSA tab and classroom key. For storage or exchange with other tools, use a format those tools support.</p>`}
              ${renderCiphertextLayout(algo)}
              <div class="mt-2 font-mono text-xs text-sky-400 bg-zinc-950 p-3 rounded-lg break-all max-h-32 overflow-y-auto" tabindex="0" role="region" aria-label="Encrypted ciphertext as base64url"${algo === "ecies" ? "" : ' aria-describedby="rsa-envelope-scope"'}>${escapeHtml(s.ciphertext)}</div>
            </div>
          `
              : ""
          }
          <p id="ciphertext-copy-status" role="status" class="text-xs text-zinc-300"></p>
        </div>
      </section>

      ${renderEcdhPanel(algo)}

      <!-- Open Panel -->
      <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
        <h2 class="text-lg font-semibold text-zinc-200 mb-1"><span aria-hidden="true">📬</span> Open (Decrypt)</h2>
        <p class="text-xs text-zinc-400 mb-4">The fields start with Bob’s private key and the current seal. If the recipient changed, enter its matching private key. Edits stay in this tab until reset or reload.</p>
        <div class="space-y-3">
          <div>
            <label for="open-privkey" class="text-xs text-zinc-400 block mb-1">Private Key (${term("PKCS8")}, ${term("base64url", "base64url")})</label>
            <input id="open-privkey" type="text" aria-describedby="open-key-scope" value="${escapeHtml(s.openKeyDraft ?? s.bob.privateKeyB64)}"
              class="w-full bg-zinc-950 border border-zinc-500 text-zinc-200 text-xs font-mono rounded-lg p-3 focus:outline-2 focus:outline-amber-400 focus:border-amber-400"
              placeholder="Paste a matching classroom private key..."
            />
            <p id="open-key-scope" class="mt-1 text-xs text-zinc-300">Use classroom keys only. This field holds exportable key bytes in the page. Browser scripts or extensions can read them, and copying them can leave copies in the clipboard, URLs or logs.</p>
          </div>
          <div>
            <label for="open-ciphertext" class="text-xs text-zinc-400 block mb-1">Ciphertext</label>
            <textarea id="open-ciphertext" rows="3"
              class="w-full bg-zinc-950 border border-zinc-500 text-zinc-200 text-sm font-mono rounded-lg p-3 focus:outline-2 focus:outline-amber-400 focus:border-amber-400 resize-y"
              placeholder="Paste ciphertext here..."
            >
${escapeHtml(s.openCiphertextDraft ?? s.ciphertext)}</textarea>
          </div>
          <div class="flex flex-wrap gap-2">
            <button id="btn-open" class="min-h-[44px] px-4 py-2 rounded-lg bg-violet-500 text-zinc-950 font-medium text-sm hover:bg-violet-400 aria-disabled:opacity-60 transition-colors focus:outline-2 focus:outline-violet-400 focus:outline-offset-2">
              Open with entered key
            </button>
            <button id="btn-open-reset" class="min-h-[44px] px-4 py-2 rounded-lg bg-zinc-800 text-zinc-200 text-sm border border-zinc-500 hover:bg-zinc-700 focus:outline-2 focus:outline-violet-400 focus:outline-offset-2">
              Reset Open fields
            </button>
            ${
              s.eve.privateKeyB64 && s.ciphertext
                ? `<button id="btn-open-wrong" class="min-h-[44px] px-4 py-2 rounded-lg bg-zinc-800 text-red-300 font-medium text-sm border border-red-500 hover:bg-zinc-700 transition-colors focus:outline-2 focus:outline-red-400 focus:outline-offset-2">
                     Try opening with Eve's key
                   </button>`
                : ""
            }
          </div>
          ${
            s.eve.privateKeyB64 && s.ciphertext
              ? `<p class="text-xs text-zinc-400">For a letter sealed to Bob: ${algo === "ecies"
                ? `A different ${term("ECDH")} shared secret produces a different AES key. The ${term("AES-GCM")} tag check rejects the envelope.`
                : "The RSA-OAEP unwrap rejects Eve’s private key before the browser tries AES-GCM decryption."}</p>`
              : ""
          }
          <div id="open-result" class="hidden mt-3" role="region" aria-label="Open result">
            <div class="result-label text-xs text-zinc-400 block mb-1">Decrypted Message</div>
            <div id="open-plaintext" style="white-space: pre-wrap; overflow-wrap: anywhere" class="text-sm text-zinc-100 bg-zinc-950 p-3 rounded-lg border border-emerald-800"></div>
            <p id="open-authentication-scope" class="mt-2 text-xs text-zinc-300" hidden>
              The AES-GCM tag verified with this letter’s content key. Anyone with the recipient’s public key can seal a letter.
              Establishing who sent it requires separate evidence, such as a verified signature tied to the sender’s identity.
            </p>
          </div>
        </div>
      </section>

      ${renderMitmPanel(algo)}
    </div>
  `;
}

function renderCompare(): string {
  const algos: ("ecies" | "rsa2048" | "rsa4096")[] = ["ecies", "rsa2048", "rsa4096"];
  const labels = { ecies: "ECIES P-256", rsa2048: "RSA-2048", rsa4096: "RSA-4096" };

  const metrics = (a: Algorithm) => benchmarkResults?.[a] ?? state[a].metrics;
  const hasData = benchmarkResults !== null || algos.some((a) =>
    state[a].publicKeyB64 || state[a].metrics.ciphertextSizeBytes || state[a].metrics.open,
  );

  return `
    <section class="bg-zinc-900 rounded-xl p-6 border border-zinc-800">
      <div class="flex flex-wrap items-center justify-between gap-3 mb-4">
        <h2 class="text-lg font-semibold text-zinc-200"><span aria-hidden="true">📊</span> Side-by-Side Comparison</h2>
        <button id="btn-benchmark" ${benchmarkRunning ? 'aria-busy="true" aria-disabled="true"' : ""}
          class="min-h-[44px] px-4 py-2 rounded-lg bg-amber-500 border border-amber-700 text-zinc-950 font-medium text-sm hover:bg-amber-400 transition-colors focus:outline-2 focus:outline-amber-400 focus:outline-offset-2">
          ${benchmarkRunning ? `<span class="spinner" aria-hidden="true"></span> Benchmarking…` : "⏱ Run Benchmark"}
        </button>
      </div>
      <p class="text-xs text-zinc-400 mb-4">
        The benchmark generates one recipient keypair per algorithm and seals the same ${BENCH_MESSAGE.byteLength} plaintext bytes ${BENCH_ITERATIONS} times. Open repeats the last envelope sealed by that algorithm ${BENCH_ITERATIONS} times.
        Wall-clock samples vary with the browser, device and load.
      </p>
      <p id="benchmark-source" role="status" class="text-xs text-zinc-400 mb-4">
        ${benchmarkRunning ? `Measuring with separate benchmark keys.${hasData ? " This table shows workbench measurements while the benchmark runs." : ""}` : benchmarkFailed ? "Benchmark did not finish. Workbench measurements may use different plaintext lengths." : benchmarkResults ? "Showing this browser’s completed benchmark run." : "Workbench measurements may use different plaintext lengths."}
      </p>
      ${
        !hasData
          ? `<p class="text-sm text-zinc-400">Run the benchmark above, or generate keys and encrypt messages in each tab, to see comparisons.</p>`
          : `
        <div class="overflow-x-auto" tabindex="0" role="region" aria-label="Algorithm comparison table">
          <table class="w-full text-sm">
            <thead>
              <tr class="text-zinc-400 text-xs text-left border-b border-zinc-800">
                <th class="py-2 pr-4">Metric</th>
                ${algos.map((a) => `<th class="py-2 px-4">${labels[a]}</th>`).join("")}
              </tr>
            </thead>
            <tbody class="text-zinc-300">
              ${compareRow("Classical strength", algos.map((a) => CLASSICAL_STRENGTH[a]))}
              ${compareRow(benchmarkResults ? "Keygen time (one sample)" : "Keygen time", algos.map((a) => fmtMs(metrics(a).keygenTimeMs)))}
              ${compareRow("Public key size", algos.map((a) => fmtBytes(metrics(a).publicKeySizeBytes)))}
              ${compareRow("Private key size", algos.map((a) => fmtBytes(metrics(a).privateKeySizeBytes)))}
              ${compareRow(benchmarkResults ? "Seal time (median, min–max)" : "Encrypt time", algos.map((a) => benchmarkResults ? fmtBatch(benchmarkResults[a].seal) : fmtMs(state[a].metrics.encryptTimeMs)))}
              ${compareRow(benchmarkResults ? "Binary envelope size" : "Sealed envelope size", algos.map((a) => fmtBytes(metrics(a).ciphertextSizeBytes)))}
              ${compareRow(benchmarkResults ? "Open time (median, min–max)" : "Open time", algos.map((a) => benchmarkResults ? fmtBatch(benchmarkResults[a].open) : fmtMs(state[a].metrics.open?.timeMs ?? 0)))}
              ${benchmarkResults ? "" : compareRow("Opened envelope size", algos.map((a) => fmtBytes(state[a].metrics.open?.envelopeBytes ?? 0)))}
            </tbody>
          </table>
        </div>
        <p class="text-xs text-zinc-400 mt-3">
          These approximate classical strengths compare attack effort using exhaustive symmetric-key search as a reference.
          A uniform 128-bit key has 2<sup>128</sup> possible values. A search without repeated guesses takes about
          2<sup>127</sup> guesses on average.
          <a class="underline" href="https://doi.org/10.6028/NIST.SP.800-57pt1r5">NIST SP 800-57 Part 1 Rev. 5, Table 2</a>
          lists about 128 bits for P-256 and 112 bits for RSA-2048. RSA-4096 lies between the listed
          3,072-bit and 7,680-bit RSA moduli for the 128-bit and 192-bit categories, respectively.
          The table gives no point estimate for RSA-4096.
        </p>
        <p class="text-xs text-zinc-300 mt-2 p-3 rounded-lg border border-amber-800 bg-zinc-950">
          <strong class="text-amber-300">Compare the encodings:</strong> The lab exports a P-256 public key as a
          65-byte uncompressed point and exports RSA keys as SPKI DER, which includes algorithm and encoding fields.
          Key sizes count the exported bytes. Envelope sizes include lab headers where present, the ephemeral public key or wrapped AES key, the IV, ciphertext and authentication tag. The copyable base64url text encodes these same bytes and has a different length. Use the classical strength row to compare estimated resistance.
        </p>

        <!-- Key size visual bar chart -->
        <div class="mt-6">
          <h3 class="text-sm font-medium text-zinc-400 mb-3">Public Key Size Comparison</h3>
          <div class="space-y-2">
            ${algos
              .map((a) => {
                const bytes = metrics(a).publicKeySizeBytes;
                const max = Math.max(...algos.map((x) => metrics(x).publicKeySizeBytes), 1);
                const pct = (bytes / max) * 100;
                return `
                  <div class="flex items-center gap-3" role="img" aria-label="${labels[a]}: ${bytes ? `${bytes} bytes` : "size not measured"}">
                    <span class="text-xs text-zinc-400 w-20 shrink-0">${labels[a]}</span>
                    <div class="flex-1 key-bar-track rounded-full h-4 overflow-hidden">
                      <div class="h-full key-bar rounded-full transition-all" style="width: ${pct}%"></div>
                    </div>
                    <span class="text-xs text-zinc-400 w-20 text-right">${fmtBytes(bytes)}</span>
                  </div>
                `;
              })
              .join("")}
          </div>
        </div>
      `
      }
    </section>
  `;
}

function compareRow(label: string, values: string[]): string {
  return `<tr class="border-b border-zinc-800/50">
    <td class="py-2 pr-4 text-zinc-400">${label}</td>
    ${values.map((v) => `<td class="py-2 px-4 font-mono">${v}</td>`).join("")}
  </tr>`;
}

function fmtMs(ms: number): string {
  return ms ? `${ms.toFixed(1)} ms` : "—";
}
function fmtBatch(timing: BatchTiming): string {
  return `${timing.medianMs.toFixed(2)} ms (${timing.minMs.toFixed(2)}–${timing.maxMs.toFixed(2)} ms)`;
}
function fmtBytes(b: number): string {
  return b ? `${b} B` : "—";
}

function renderHowItWorksModal(): string {
  return `
    <dialog id="modal-how" class="fixed inset-0 m-0 h-full w-full max-h-none max-w-none bg-black/60 backdrop-blur-sm hidden z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="modal-title">
      <div class="bg-zinc-900 border border-zinc-700 rounded-2xl max-w-2xl w-full max-h-[80vh] overflow-y-auto p-8">
        <div class="flex justify-between items-start mb-6">
          <h2 id="modal-title" class="text-xl font-bold text-zinc-100">How It Works</h2>
          <button id="btn-close-modal" class="min-h-[44px] min-w-[44px] inline-flex items-center justify-center text-zinc-400 hover:text-zinc-300 text-xl before:content-['\\2715']" aria-label="Close"></button>
        </div>

        <div class="space-y-6 text-sm text-zinc-300">
          <div>
            <h3 class="font-semibold text-amber-400 mb-2">The two-party model</h3>
            <p>Alice seals a letter to <span class="text-emerald-300">Bob's public key</span>. On the receiving side, <span class="text-emerald-300">Bob's private key</span> lets him derive the AES content key in the P-256 profile or unwrap it in the RSA profile. Alice's ordinary private key plays no part in sealing to Bob. The sender also has the content key during sealing. Anyone who obtains that key can open the ${term("AES-GCM")} ciphertext.</p>
            <p class="mt-2">Use the seal panel to encrypt to Bob, open it with Bob's key, then try Eve’s key. The P-256 envelope fails the AES-GCM tag check. The RSA envelope fails during OAEP key unwrap.</p>
          </div>

          <div>
            <h3 class="font-semibold text-amber-400 mb-2">Iron Letter ECIES-style P-256 profile</h3>
            <div class="bg-zinc-950 rounded-lg p-4 font-mono text-xs text-zinc-400 space-y-1">
              <p>1. Generate ephemeral ECDH keypair (P-256)</p>
              <p>2. ECDH: ephemeral private × recipient public → shared secret</p>
              <p>3. HKDF-SHA256: 32 zero salt bytes; info = “iron-letter-ecies-v2” ‖ four-byte header ‖ ephemeral public key ‖ recipient public key; output = 32-byte AES key</p>
              <p>4. AES-256-GCM: 12-byte random IV, 16-byte tag, empty associated data</p>
              <p>5. Lab-local base64url envelope: header 49 4c 02 01 (Iron Letter, version 2, suite 1) ‖ 65-byte uncompressed ephemeral public key ‖ IV ‖ ciphertext and tag</p>
            </div>
            <p class="mt-2 text-zinc-400 text-xs">The fixed zero salt supplies no secret entropy. ECDH establishes shared bytes, and identifying the recipient requires separately authenticating their public key. Never repeat a GCM nonce with the same key. The lab generates a fresh ephemeral key and IV for each seal. The envelope carries the ephemeral public key. The private key stays local to sealing, and browser memory erasure is outside what this demo can verify. The key derivation binds the header and the exact uncompressed public keys. Opening authenticates the message in that context. Earlier unversioned envelopes are unsupported; use Seal to create a new one. Anyone with the recipient’s public key can seal a letter, so opening does not identify the sender.</p>
          </div>

          <div>
            <h3 class="font-semibold text-amber-400 mb-2">RSA-OAEP Hybrid</h3>
            <div class="bg-zinc-950 rounded-lg p-4 font-mono text-xs text-zinc-400 space-y-1">
              <p>1. Generate random AES-256-GCM key</p>
              <p>2. Wrap the 32-byte AES key with RSA-OAEP (SHA-256, MGF1-SHA-256, empty label)</p>
              <p>3. Encrypt the message with AES-256-GCM using a fresh 12-byte IV and a 16-byte tag</p>
              <p>4. Lab-local output: wrapped AES key ‖ IV ‖ ciphertext and tag</p>
            </div>
            <p class="mt-2 text-zinc-400 text-xs">Lab-generated RSA keys use public exponent 65537. The browser supplies the randomness for key generation, OAEP and the IV. The lesson shows their outputs. Evaluating the browser's random generator requires separate evidence. The selected tab supplies the modulus size for parsing this local envelope. Typical SPKI public-key sizes are 294 bytes for RSA-2048 and 550 bytes for RSA-4096.</p>
            <p class="mt-2 text-zinc-400 text-xs"><a class="underline" href="https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1">RFC 8017 §7.1</a> defines the ${term("OAEP")} encoding. The OAEP input is the AES key. AES-GCM handles the message bytes.</p>
          </div>

          <div>
            <h3 class="font-semibold text-amber-400 mb-2">Key takeaway</h3>
            <p>The lab's P-256 point uses 65 bytes in uncompressed form. The RSA public-key examples use SPKI encoding and different parameter sizes. NIST places P-256 and 3,072-bit RSA in the same approximate 128-bit classical strength category. Compare the operation timings on your device. Both profiles use public-key operations to protect a symmetric encryption key.</p>
          </div>
        </div>
      </div>
    </dialog>
  `;
}

// ── Event Binding ────────────────────────────────────────────────────

function renderShareQr(algo: "ecies" | "rsa2048" | "rsa4096") {
  const button = document.getElementById("btn-qr")!;
  const container = document.getElementById("qr-container")!;
  const visible = qrVisible[algo];
  button.setAttribute("aria-expanded", String(visible));
  container.classList.toggle("hidden", !visible);
  if (!visible) return;

  try {
    container.innerHTML = generateQrSvg(buildShareUrl(state[algo].publicKeyB64, algo));
  } catch {
    container.innerHTML = '<p class="text-xs text-amber-400">This share URL could not be encoded as a QR code. Use “Copy share URL” instead.</p>';
    announce("This share URL could not be encoded as a QR code. Use Copy share URL instead.");
  }
}

function bindEvents() {
  document.getElementById("btn-theme")?.addEventListener("click", () => {
    const nextTheme: Theme = getCurrentTheme() === "dark" ? "light" : "dark";
    applyTheme(nextTheme);
  });

  // Tab switching
  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentTab = btn.dataset["tab"] as Tab;
      render();
      document.getElementById(btn.id)?.focus({ preventScroll: true });
    });
  });

  const howDialog = document.querySelector<HTMLDialogElement>("#modal-how")!;
  document.getElementById("btn-how")?.addEventListener("click", showHowDialog);
  document.getElementById("btn-close-modal")?.addEventListener("click", closeModal);
  howDialog.addEventListener("click", (event) => {
    if (event.target === howDialog) closeModal();
  });
  howDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeModal();
  });
  howDialog.addEventListener("keydown", (event) => {
    if (event.key !== "Tab") return;
    const controls = Array.from(
      howDialog.querySelectorAll<HTMLElement>("button, a[href], [tabindex]"),
    ).filter((control) => control.tabIndex >= 0 && !control.matches(":disabled") && control.getClientRects().length > 0);
    const first = controls[0];
    const last = controls[controls.length - 1];
    const boundary = event.shiftKey ? first : last;
    if (document.activeElement === boundary) {
      event.preventDefault();
      (event.shiftKey ? last : first)?.focus();
    }
  });

  // Tab keyboard navigation (arrow keys)
  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
    btn.addEventListener("keydown", (e) => {
      const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>("[data-tab]"));
      const idx = tabs.indexOf(btn);
      let next = -1;
      if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
      if (next >= 0) {
        e.preventDefault();
        tabs[next]!.click();
      }
    });
  });

  // Benchmark (Compare tab)
  document.getElementById("btn-benchmark")?.addEventListener("click", () => {
    void runBenchmark();
  });

  if (currentTab === "suci") {
    const clearPreviousSuciResult = () => {
      suciRunId += 1;
      clearSuciResult("Generate to see the actual bytes.");
    };
    (document.getElementById("suci-msin") as HTMLInputElement | null)?.addEventListener("input", (event) => {
      suci.msin = (event.currentTarget as HTMLInputElement).value;
      clearPreviousSuciResult();
    });
    (document.getElementById("suci-scenario") as HTMLSelectElement | null)?.addEventListener("change", (event) => {
      suci.scenario = (event.currentTarget as HTMLSelectElement).value as SuciScenario;
      clearPreviousSuciResult();
      const tamper = document.getElementById("suci-tamper") as HTMLInputElement;
      tamper.disabled = suci.scenario !== "profile-a";
      document.getElementById("suci-transmission")!.innerHTML = renderSuciTransmission();
    });
    (document.getElementById("suci-tamper") as HTMLInputElement | null)?.addEventListener("change", (event) => {
      suci.tamper = (event.currentTarget as HTMLInputElement).checked;
      clearPreviousSuciResult();
    });
    document.getElementById("suci-build")?.addEventListener("click", async (event) => {
      if (suciBusy) return;
      suciBusy = true;
      const button = event.currentTarget as HTMLButtonElement;
      button.setAttribute("aria-disabled", "true");
      button.setAttribute("aria-busy", "true");
      try {
        await runSuci();
      } finally {
        suciBusy = false;
        const current = document.getElementById("suci-build");
        current?.removeAttribute("aria-disabled");
        current?.removeAttribute("aria-busy");
      }
    });
    return;
  }

  if (currentTab === "compare") return;
  const algo = currentTab;
  const s = state[algo];

  if (state[algo].publicKeyB64) renderShareQr(algo);

  // Keygen
  document.getElementById("btn-keygen")?.addEventListener("click", async (e) => {
    if (s.keygenBusy) return;
    const button = e.currentTarget as HTMLButtonElement;
    s.keygenBusy = true;
    s.keygenError = null;
    document.getElementById("keygen-error")?.remove();
    button.setAttribute("aria-busy", "true");
    button.setAttribute("aria-disabled", "true");
    button.textContent = "Generating classroom keypairs…";
    announce("Generating classroom keypairs…");
    let status: string;
    try {
      await doKeygen(algo);
      status = "Classroom keypairs generated.";
    } catch {
      const previous = s.publicKeyB64
        ? (algo === "ecies" ? "The previous keys and ECDH sample are still active. " : "The previous keys are still active. ")
        : "";
      status = `Could not generate the classroom keypairs. ${previous}Try again.`;
      s.keygenError = status;
    } finally {
      s.keygenBusy = false;
    }
    if (currentTab !== algo) return;
    renderPreservingInteraction();
    announce(status);
  });

  // An edited draft and recipient retire any previously sealed output.
  const draft = document.getElementById("seal-message") as HTMLTextAreaElement | null;
  const recipient = document.getElementById("seal-recipient-pk") as HTMLInputElement | null;
  draft?.addEventListener("input", () => {
    s.sealDraft = draft.value;
    retireSealResult(s);
  });
  recipient?.addEventListener("input", () => {
    s.recipientB64 = recipient.value;
    retireSealResult(s);
  });
  document.getElementById("btn-seal")?.addEventListener("click", async (e) => {
    if (s.sealBusy) return;
    const button = e.currentTarget as HTMLButtonElement;
    s.sealBusy = true;
    button.setAttribute("aria-busy", "true");
    button.setAttribute("aria-disabled", "true");
    announce("Sealing letter…");
    const seal = doSeal(algo);
    const revision = s.sealRevision;
    try {
      await seal;
    } finally {
      s.sealBusy = false;
      if (currentTab === algo && revision !== s.sealRevision) {
        const current = document.getElementById("btn-seal");
        current?.removeAttribute("aria-busy");
        current?.removeAttribute("aria-disabled");
        if (document.getElementById("status-announcer")?.textContent === "Sealing letter…") announce("");
      } else if (currentTab === algo) {
        const status = document.getElementById("status-announcer")?.textContent;
        const firstInvalid = s.sealStatus?.invalidFields?.[0];
        renderPreservingInteraction();
        if (firstInvalid && document.activeElement?.id === "btn-seal") {
          document.getElementById(firstInvalid)?.focus();
        }
        announce(status === "Sealing letter…" ? "" : status ?? "");
      }
    }
  });

  const openKey = document.querySelector<HTMLInputElement>("#open-privkey")!;
  const openCiphertext = document.querySelector<HTMLTextAreaElement>("#open-ciphertext")!;
  const retireOpenAfterEdit = () => {
    const hadMissingInput = openKey.hasAttribute("aria-invalid") || openCiphertext.hasAttribute("aria-invalid");
    clearOpenResult(s);
    if (!hadMissingInput || !showMissingOpenInputs(openKey, openCiphertext)) announce("");
  };
  openKey.addEventListener("input", () => {
    s.openKeyDraft = openKey.value;
    retireOpenAfterEdit();
  });
  openCiphertext.addEventListener("input", () => {
    s.openCiphertextDraft = openCiphertext.value;
    retireOpenAfterEdit();
  });
  document.getElementById("btn-open-reset")?.addEventListener("click", () => {
    s.openKeyDraft = null;
    s.openCiphertextDraft = null;
    openKey.value = s.bob.privateKeyB64;
    openCiphertext.value = s.ciphertext;
    clearOpenResult(s);
    announce("Open fields reset to Bob’s key and the current seal.");
  });

  // Open
  document.getElementById("btn-open")?.addEventListener("click", async (e) => {
    const button = e.currentTarget as HTMLButtonElement;
    if (button.getAttribute("aria-busy") === "true") return;
    button.setAttribute("aria-busy", "true");
    button.setAttribute("aria-disabled", "true");
    announce("Opening the current envelope.");
    try {
      await doOpen(algo);
    } finally {
      button.removeAttribute("aria-busy");
      button.removeAttribute("aria-disabled");
    }
  });

  // Open with the WRONG (Eve's) private key — proves asymmetry by failing loudly.
  document.getElementById("btn-open-wrong")?.addEventListener("click", async (e) => {
    await withBusy(e.currentTarget as HTMLButtonElement, "Trying Eve's key…", () => doOpenWrong(algo));
  });

  // Man-in-the-middle exhibit (ECIES tab). The result block is swapped in place
  // rather than re-rendering the page, so the learner keeps their message text
  // and can run both variants back to back.
  const mitmMessage = document.getElementById("mitm-message") as HTMLTextAreaElement | null;
  mitmMessage?.addEventListener("input", () => {
    mitm.message = mitmMessage.value;
  });
  const mitmTamper = document.getElementById("mitm-tamper") as HTMLInputElement | null;
  mitmTamper?.addEventListener("change", () => {
    mitm.tamper = mitmTamper.checked;
  });
  document.getElementById("btn-mitm-unauth")?.addEventListener("click", async (e) => {
    await withBusy(e.currentTarget as HTMLButtonElement, "Intercepting…", () => doMitm(false));
  });
  document.getElementById("btn-mitm-auth")?.addEventListener("click", async (e) => {
    await withBusy(e.currentTarget as HTMLButtonElement, "Verifying…", () => doMitm(true));
  });

  bindClipboardCopy("btn-copy-ct", "ciphertext-copy-status", "Ciphertext", () => s.ciphertext);
  bindClipboardCopy("btn-copy-url", "share-copy-status", "Share URL", () => buildShareUrl(s.publicKeyB64, algo));

  document.getElementById("btn-qr")?.addEventListener("click", () => {
    qrVisible[algo] = !qrVisible[algo];
    renderShareQr(algo);
  });
}

// ── Crypto Operations ────────────────────────────────────────────────

async function doKeygen(algo: "ecies" | "rsa2048" | "rsa4096") {
  const s = state[algo];
  const replaceBob = (bob: AlgoState["bob"]) => {
    if (s.recipientB64 === null && s.bob.publicKeyB64 !== bob.publicKeyB64) {
      retireSealResult(s, currentTab === algo);
    }
    if (s.openKeyDraft === null && s.bob.privateKeyB64 !== bob.privateKeyB64) s.metrics.open = null;
    s.bob = bob;
  };
  if (algo === "ecies") {
    // Generate THREE independent keypairs so the two-party model is real:
    //   Alice  = "You" (the historical publicKey/privateKey fields; sender)
    //   Bob    = the recipient (his public key is the seal default)
    //   Eve    = an eavesdropper (her private key is the "wrong key" demo)
    const { result: aliceKp, timeMs } = await measure(() => ecies.generateKeypair());
    const [bobKp, eveKp] = await Promise.all([
      ecies.generateKeypair(),
      ecies.generateKeypair(),
    ]);
    const [aliceEx, bobEx, eveEx] = await Promise.all([
      ecies.exportKeys(aliceKp),
      ecies.exportKeys(bobKp),
      ecies.exportKeys(eveKp),
    ]);
    // Prepare the matching ECDH sample before replacing any displayed keys.
    const ecdhDemo = await ecies.deriveEcdhDemo(bobKp);
    s.publicKey = aliceKp.publicKey;
    s.privateKey = aliceKp.privateKey;
    s.publicKeyB64 = aliceEx.publicKeyB64;
    s.privateKeyB64 = aliceEx.privateKeyB64;
    replaceBob({ publicKey: bobKp.publicKey, privateKey: bobKp.privateKey, publicKeyB64: bobEx.publicKeyB64, privateKeyB64: bobEx.privateKeyB64 });
    s.eve = { publicKey: eveKp.publicKey, privateKey: eveKp.privateKey, publicKeyB64: eveEx.publicKeyB64, privateKeyB64: eveEx.privateKeyB64 };
    s.metrics.keygenTimeMs = timeMs;
    s.metrics.publicKeySizeBytes = aliceEx.publicKeyRaw.byteLength;
    s.metrics.privateKeySizeBytes = aliceEx.privateKeyPkcs8.byteLength;
    s.ecdhDemo = ecdhDemo;
  } else {
    const bits = algo === "rsa2048" ? 2048 : 4096;
    const { result: aliceKp, timeMs } = await measure(() => rsa.generateKeypair(bits as rsa.RsaKeySize));
    const [bobKp, eveKp] = await Promise.all([
      rsa.generateKeypair(bits as rsa.RsaKeySize),
      rsa.generateKeypair(bits as rsa.RsaKeySize),
    ]);
    const [aliceEx, bobEx, eveEx] = await Promise.all([
      rsa.exportKeys(aliceKp),
      rsa.exportKeys(bobKp),
      rsa.exportKeys(eveKp),
    ]);
    s.publicKey = aliceKp.publicKey;
    s.privateKey = aliceKp.privateKey;
    s.publicKeyB64 = aliceEx.publicKeyB64;
    s.privateKeyB64 = aliceEx.privateKeyB64;
    replaceBob({ publicKey: bobKp.publicKey, privateKey: bobKp.privateKey, publicKeyB64: bobEx.publicKeyB64, privateKeyB64: bobEx.privateKeyB64 });
    s.eve = { publicKey: eveKp.publicKey, privateKey: eveKp.privateKey, publicKeyB64: eveEx.publicKeyB64, privateKeyB64: eveEx.privateKeyB64 };
    s.metrics.keygenTimeMs = timeMs;
    s.metrics.publicKeySizeBytes = aliceEx.publicKeySpki.byteLength;
    s.metrics.privateKeySizeBytes = aliceEx.privateKeyPkcs8.byteLength;
    s.ecdhDemo = null;
  }
}

function retireSealResult(s: AlgoState, visible = true) {
  const retiredStatus = s.sealStatus?.text;
  s.sealRevision++;
  s.sealStatus = null;
  s.ciphertext = "";
  s.metrics.ciphertextSizeBytes = 0;
  s.metrics.encryptTimeMs = 0;
  s.metrics.open = null;
  if (!visible) return;
  const openInput = document.getElementById("open-ciphertext") as HTMLTextAreaElement | null;
  if (openInput && s.openCiphertextDraft === null) openInput.value = "";
  document.getElementById("seal-output")?.remove();
  document.getElementById("seal-error")?.remove();
  if (retiredStatus && document.getElementById("status-announcer")?.textContent === retiredStatus) {
    announce("");
  }
  const recipient = document.getElementById("seal-recipient-pk");
  recipient?.removeAttribute("aria-invalid");
  recipient?.setAttribute("aria-describedby", "seal-recipient-scope");
  const message = document.getElementById("seal-message");
  message?.removeAttribute("aria-invalid");
  message?.removeAttribute("aria-describedby");
  const copyStatus = document.getElementById("ciphertext-copy-status");
  if (copyStatus) copyStatus.textContent = "";
  clearOpenResult(s);
}

function checkRsaTabKey(key: CryptoKey, expectedSize: rsa.RsaKeySize, description: string) {
  const { modulusLength } = key.algorithm as RsaHashedKeyAlgorithm;
  if (modulusLength === expectedSize) return;
  const instruction = modulusLength === 2048 || modulusLength === 4096
    ? `Select RSA-${modulusLength} or enter`
    : "Enter";
  throw new Error(`${instruction} an RSA-${expectedSize} ${description}.`);
}

async function doSeal(algo: "ecies" | "rsa2048" | "rsa4096") {
  const s = state[algo];
  retireSealResult(s);
  const revision = s.sealRevision;
  const recipientPkB64 = (document.getElementById("seal-recipient-pk") as HTMLInputElement).value.trim();
  const message = (document.getElementById("seal-message") as HTMLTextAreaElement).value;

  if (!recipientPkB64 || !message) {
    const invalidFields: SealField[] = [];
    if (!recipientPkB64) invalidFields.push("seal-recipient-pk");
    if (!message) invalidFields.push("seal-message");
    const text = !recipientPkB64
      ? message ? "Enter a recipient public key to seal." : "Enter a recipient public key and a message to seal."
      : "Enter a message to seal.";
    s.sealStatus = { kind: "error", text, invalidFields };
    announce(text);
    return;
  }

  const plaintext = new TextEncoder().encode(message);
  try {
    if (algo === "ecies") {
      const pubKey = await ecies.importPublicKey(recipientPkB64);
      const { result: envelope, timeMs } = await measure(() => ecies.seal(pubKey, plaintext));
      if (revision !== s.sealRevision) return;
      s.ciphertext = ecies.serializeEnvelope(envelope);
      s.metrics.encryptTimeMs = timeMs;
      s.metrics.ciphertextSizeBytes = ecies.ECIES_HEADER_BYTES + envelope.ephemeralPub.length + envelope.iv.length + envelope.ciphertext.length;
    } else {
      const keySize = algo === "rsa2048" ? 2048 : 4096;
      const pubKey = await rsa.importPublicKey(recipientPkB64);
      checkRsaTabKey(pubKey, keySize, "recipient public key");
      const { result: envelope, timeMs } = await measure(() => rsa.seal(pubKey, plaintext));
      if (revision !== s.sealRevision) return;
      s.ciphertext = rsa.serializeEnvelope(envelope, keySize);
      s.metrics.encryptTimeMs = timeMs;
      s.metrics.ciphertextSizeBytes = envelope.wrappedKey.length + envelope.iv.length + envelope.ciphertext.length;
    }
    announce(`Letter sealed — ${s.metrics.ciphertextSizeBytes} bytes.`);
  } catch (error) {
    if (revision !== s.sealRevision) return;
    const messageText = error instanceof Error ? error.message : "Encryption failed.";
    s.sealStatus = { kind: "error", text: messageText };
    announce(messageText);
  }
}

async function doOpen(algo: "ecies" | "rsa2048" | "rsa4096") {
  const s = state[algo];
  const keyInput = document.getElementById("open-privkey") as HTMLInputElement;
  const ciphertextInput = document.getElementById("open-ciphertext") as HTMLTextAreaElement;
  const privKeyB64 = keyInput.value.trim();
  const ctText = ciphertextInput.value.trim();

  clearOpenResult(s);
  const revision = openRevision;
  const stillCurrent = () => revision === openRevision && keyInput.isConnected;
  if (!privKeyB64 || !ctText) {
    showMissingOpenInputs(keyInput, ciphertextInput)?.focus();
    return;
  }

  let privateKey: CryptoKey;
  try {
    if (algo === "ecies") {
      privateKey = await ecies.importPrivateKey(privKeyB64);
    } else {
      privateKey = await rsa.importPrivateKey(privKeyB64);
      checkRsaTabKey(privateKey, algo === "rsa2048" ? 2048 : 4096, "private key");
    }
  } catch (error) {
    if (!stillCurrent()) return;
    const details = error instanceof Error ? error.message : "The private key could not be read.";
    keyInput.setAttribute("aria-invalid", "true");
    keyInput.setAttribute("aria-describedby", "open-key-scope open-plaintext");
    showResultMessage(details, true, "Open rejected");
    if (document.activeElement?.id === "btn-open") keyInput.focus();
    return;
  }

  function readEnvelope<T>(parse: () => T): T | null {
    if (!stillCurrent()) return null;
    try {
      return parse();
    } catch (error) {
      const details = error instanceof Error ? error.message : "The envelope could not be read.";
      ciphertextInput.setAttribute("aria-invalid", "true");
      ciphertextInput.setAttribute("aria-describedby", "open-plaintext");
      showResultMessage(details, true, "Open rejected");
      if (document.activeElement?.id === "btn-open") ciphertextInput.focus();
      return null;
    }
  }

  try {
    let plaintext: Uint8Array;
    let timeMs: number;
    let envelopeBytes: number;

    if (algo === "ecies") {
      const envelope = readEnvelope(() => ecies.deserializeEnvelope(ctText));
      if (!envelope) return;
      envelopeBytes = ecies.ECIES_HEADER_BYTES + envelope.ephemeralPub.length + envelope.iv.length + envelope.ciphertext.length;
      ({ result: plaintext, timeMs } = await measure(() => ecies.open(privateKey, envelope)));
    } else {
      const keySize = algo === "rsa2048" ? 2048 : 4096;
      const envelope = readEnvelope(() => rsa.deserializeEnvelope(ctText, keySize));
      if (!envelope) return;
      envelopeBytes = envelope.wrappedKey.length + envelope.iv.length + envelope.ciphertext.length;
      ({ result: plaintext, timeMs } = await measure(() => rsa.open(privateKey, envelope)));
    }

    if (!stillCurrent()) return;
    s.metrics.open = { timeMs, envelopeBytes };

    let decoded: string;
    try {
      decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
    } catch {
      const size = `${plaintext.length} plaintext ${plaintext.length === 1 ? "byte" : "bytes"}`;
      showResultMessage(`The tag verified for ${size}. These bytes cannot be displayed as UTF-8 text.`, false, "Authenticated non-text data");
      return;
    }
    if (plaintext.length === 0) {
      showResultMessage("This authenticated message contains 0 plaintext bytes.", false, "Authenticated empty message");
      return;
    }
    showResultMessage(decoded, false, `Decrypted Message — ${timeMs.toFixed(1)}ms`);
  } catch (e) {
    const messageText = e instanceof Error ? e.message : "Decryption failed.";
    if (stillCurrent()) showResultMessage(messageText, true, "Open rejected");
  }
}

async function doOpenWrong(algo: "ecies" | "rsa2048" | "rsa4096") {
  const privateKey = state[algo].eve.privateKeyB64;
  const input = document.getElementById("open-ciphertext") as HTMLTextAreaElement;
  const ciphertext = input.value.trim();

  clearOpenResult(state[algo]);
  const revision = openRevision;
  const stillCurrent = () => revision === openRevision && input.isConnected;
  if (!privateKey || !ciphertext) {
    showResultMessage("Enter a sealed envelope and generate the classroom keys before trying Eve's key.", true, "Eve's attempt — no check");
    return;
  }

  let openEnvelope: () => Promise<Uint8Array>;
  try {
    if (algo === "ecies") {
      const envelope = ecies.deserializeEnvelope(ciphertext);
      openEnvelope = async () => ecies.open(await ecies.importPrivateKey(privateKey), envelope);
    } else {
      const keySize = algo === "rsa2048" ? 2048 : 4096;
      const envelope = rsa.deserializeEnvelope(ciphertext, keySize);
      openEnvelope = async () => rsa.open(await rsa.importPrivateKey(privateKey), envelope);
    }
  } catch (error) {
    const detail = error instanceof Error ? error.message : "The envelope could not be read.";
    showResultMessage(`Envelope rejected before decryption. ${detail}`, true, "Eve's attempt — no check");
    return;
  }

  try {
    await openEnvelope();
    if (stillCurrent()) {
      showResultMessage("Eve's key opened this envelope. A letter sealed to Eve's public key is meant to open with her private key.", false, "Eve's attempt — opened");
    }
  } catch {
    if (stillCurrent()) {
      showResultMessage("Eve's key could not open this envelope. A letter sealed to Bob should open with Bob's matching private key.", true, "Eve's attempt — decryption failed");
    }
  }
}

// Run the man-in-the-middle exhibit. Eve always substitutes her key here — the
// only variable is whether Alice checks the signature that would expose her.
async function doMitm(authenticated: boolean) {
  const msgEl = document.getElementById("mitm-message") as HTMLTextAreaElement | null;
  const tamperEl = document.getElementById("mitm-tamper") as HTMLInputElement | null;
  if (msgEl) mitm.message = msgEl.value;
  if (tamperEl) mitm.tamper = tamperEl.checked;

  const run = await runMitm({
    message: mitm.message,
    authenticated,
    substitute: true,
    tamper: mitm.tamper,
  });
  mitm.run = run;

  const target = document.getElementById("mitm-result");
  if (target) target.innerHTML = renderMitmRun(run);
  announce(
    run.aborted
      ? "Signature verification failed. Alice aborted; Eve recovered nothing."
      : `Eve read the letter. Alice's and Bob's secrets ${run.secretsMatch ? "match" : "differ"}.`
  );
}

// ── Benchmark (Compare tab) ──────────────────────────────────────────

async function runBenchmark() {
  if (benchmarkRunning) return;
  benchmarkRunning = true;
  benchmarkFailed = false;
  benchmarkResults = null;
  renderPreservingInteraction();
  try {
    const eciesResult = await benchmarkAlgo("ecies");
    const rsa2048 = await benchmarkAlgo("rsa2048");
    const rsa4096 = await benchmarkAlgo("rsa4096");
    benchmarkResults = { ecies: eciesResult, rsa2048, rsa4096 };
  } catch {
    benchmarkFailed = true;
  } finally {
    benchmarkRunning = false;
    if (currentTab === "compare") renderPreservingInteraction();
    announce(benchmarkFailed ? "Benchmark did not finish." : "Benchmark complete.");
  }
}

async function benchmarkAlgo(algo: Algorithm): Promise<BenchmarkResult> {
  if (algo === "ecies") {
    const { result: kp, timeMs: keygenTimeMs } = await measure(() => ecies.generateKeypair());
    const exported = await ecies.exportKeys(kp);
    const { result: envelope, ...seal } = await measureAverage(() => ecies.seal(kp.publicKey, BENCH_MESSAGE), BENCH_ITERATIONS);
    const { ephemeralPub, iv, ciphertext } = envelope;
    const { result: _opened, ...open } = await measureAverage(() => ecies.open(kp.privateKey, envelope), BENCH_ITERATIONS);
    return {
      keygenTimeMs, seal, open,
      publicKeySizeBytes: exported.publicKeyRaw.byteLength,
      privateKeySizeBytes: exported.privateKeyPkcs8.byteLength,
      ciphertextSizeBytes: ecies.ECIES_HEADER_BYTES + ephemeralPub.length + iv.length + ciphertext.length,
    };
  }
  const bits = algo === "rsa2048" ? 2048 : 4096;
  const { result: kp, timeMs: keygenTimeMs } = await measure(() => rsa.generateKeypair(bits));
  const exported = await rsa.exportKeys(kp);
  const { result: envelope, ...seal } = await measureAverage(() => rsa.seal(kp.publicKey, BENCH_MESSAGE), BENCH_ITERATIONS);
  const { wrappedKey, iv, ciphertext } = envelope;
  const { result: _opened, ...open } = await measureAverage(() => rsa.open(kp.privateKey, envelope), BENCH_ITERATIONS);
  return {
    keygenTimeMs, seal, open,
    publicKeySizeBytes: exported.publicKeySpki.byteLength,
    privateKeySizeBytes: exported.privateKeyPkcs8.byteLength,
    ciphertextSizeBytes: wrappedKey.length + iv.length + ciphertext.length,
  };
}

// ── Helpers ──────────────────────────────────────────────────────────

async function withBusy(
  btn: HTMLButtonElement,
  busyLabel: string,
  fn: () => Promise<void>
): Promise<void> {
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.setAttribute("aria-busy", "true");
  btn.innerHTML = `<span class="spinner" aria-hidden="true"></span> ${escapeHtml(busyLabel)}`;
  try {
    await fn();
  } finally {
    // The surrounding handler usually re-renders (replacing this node), but
    // restore state anyway for the open button, which does not re-render.
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
    btn.innerHTML = original;
  }
}

function escapeHtml(s: string): string {
  const div = document.createElement("div");
  div.appendChild(document.createTextNode(s));
  return div.innerHTML;
}

function bindClipboardCopy(buttonId: string, statusId: string, label: string, readValue: () => string): void {
  const button = document.getElementById(buttonId);
  const status = document.getElementById(statusId);
  if (!button || !status) return;

  let pending = false;
  button.addEventListener("click", async () => {
    const value = readValue();
    if (!value || pending) return;
    pending = true;
    status.textContent = "Copying…";
    try {
      await navigator.clipboard.writeText(value);
      if (status.isConnected) {
        status.textContent = value === readValue()
          ? `${label} copied.`
          : `Earlier ${label.toLowerCase()} copied. The displayed value has changed.`;
      }
    } catch {
      if (status.isConnected) status.textContent = `The browser blocked copying. ${label} was not copied.`;
    } finally {
      pending = false;
    }
  });
}

function announce(message: string) {
  const el = document.getElementById("status-announcer");
  if (el) el.textContent = message;
}

let openRevision = 0;

function clearOpenResult(s: AlgoState) {
  s.metrics.open = null;
  openRevision++;
  document.getElementById("open-result")?.classList.add("hidden");
  const plaintext = document.getElementById("open-plaintext");
  if (plaintext) plaintext.textContent = "";
  const key = document.getElementById("open-privkey");
  key?.removeAttribute("aria-invalid");
  key?.setAttribute("aria-describedby", "open-key-scope");
  const envelope = document.getElementById("open-ciphertext");
  envelope?.removeAttribute("aria-invalid");
  envelope?.removeAttribute("aria-describedby");
}

function showMissingOpenInputs(key: HTMLInputElement, envelope: HTMLTextAreaElement) {
  const missingKey = !key.value.trim();
  const missingEnvelope = !envelope.value.trim();
  if (!missingKey && !missingEnvelope) return;
  if (missingKey) {
    key.setAttribute("aria-invalid", "true");
    key.setAttribute("aria-describedby", "open-key-scope open-plaintext");
  }
  if (missingEnvelope) {
    envelope.setAttribute("aria-invalid", "true");
    envelope.setAttribute("aria-describedby", "open-plaintext");
  }
  const message = missingKey && missingEnvelope
    ? "Enter a private key and a sealed envelope to open."
    : missingKey ? "Enter a private key to open this envelope." : "Enter a sealed envelope to open.";
  showResultMessage(message, true, "Open rejected");
  return missingKey ? key : envelope;
}

function showResultMessage(message: string, isError: boolean, label = "Decrypted Message") {
  const resultDiv = document.getElementById("open-result");
  const ptDiv = document.getElementById("open-plaintext");
  const labelEl = resultDiv?.querySelector(".result-label");
  const authenticationScope = document.getElementById("open-authentication-scope");

  if (!resultDiv || !ptDiv || !labelEl || !authenticationScope) return;

  authenticationScope.hidden = isError;

  labelEl.textContent = label;
  ptDiv.textContent = message;
  ptDiv.className = isError
    ? "text-sm text-red-400 bg-zinc-950 p-3 rounded-lg border border-red-800"
    : "text-sm text-zinc-100 bg-zinc-950 p-3 rounded-lg border border-emerald-800";
  resultDiv.classList.remove("hidden");
  announce(isError
    ? "Open did not complete. See the Open result for details."
    : "The envelope authenticated under its content key. See the Open result for details.");
}

function showHowDialog() {
  const dialog = document.querySelector<HTMLDialogElement>("#modal-how");
  if (!dialog || dialog.open) return;
  dialog.classList.remove("hidden");
  dialog.showModal();
  document.getElementById("btn-close-modal")?.focus();
}

function closeModal() {
  const dialog = document.querySelector<HTMLDialogElement>("#modal-how[open]");
  if (!dialog) return;
  dialog.close();
  dialog.classList.add("hidden");
  document.getElementById("btn-how")?.focus();
}

// ── Deep link handling ───────────────────────────────────────────────

function handleDeepLink() {
  const params = parseCurrentUrl();
  if (!params) return;

  currentTab = params.algo === "ecies" ? "ecies" : params.algo === "rsa2048" ? "rsa2048" : "rsa4096";
  state[currentTab].recipientB64 = params.pk;
  render();
}

// ── Init ─────────────────────────────────────────────────────────────

if (!document.documentElement.getAttribute("data-theme")) {
  applyTheme("dark");
}

render();
handleDeepLink();

if (checkWebCrypto()) {
  void runStartupSelfTest().then((result) => {
    selfTestState = result.ok
      ? { status: "passed", message: result.message }
      : { status: "failed", message: result.message };
    document.getElementById("self-test-status")!.innerHTML = renderSelfTest();
    if (!result.ok) announce(result.message);
  });
}
