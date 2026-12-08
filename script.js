// Abudi Cyber Tools v1.8.3 - Browser-only tool logic
(() => {
  const startup = window.AbudiToolHostStartup;
  const pageToolIds = startup?.pageToolIds;
  const expectedToolIds = Array.from(
    document.querySelectorAll(".tool-card"),
    card => card.dataset?.toolId
  );
  if (
    startup?.status !== "ready" ||
    startup.mode !== "metadata-preflight-only" ||
    !Array.isArray(pageToolIds) ||
    pageToolIds.length !== expectedToolIds.length ||
    pageToolIds.some((id, index) => id !== expectedToolIds[index])
  ) {
    throw new Error("TOOL_HOST_STARTUP_NOT_READY");
  }
})();

// ===== DOM Helpers =====
const $ = id => document.getElementById(id);

const textInput = $("textInput");
const textAnalyzerResult = $("textAnalyzerResult");
const passwordInput = $("passwordInput");
const passwordCheckerResult = $("passwordCheckerResult");
const passwordLength = $("passwordLength");
const passwordGeneratorResult = $("passwordGeneratorResult");
const linkInput = $("linkInput");
const linkAnalyzerResult = $("linkAnalyzerResult");
const hashInput = $("hashInput");
const hashType = $("hashType");
const hashResult = $("hashResult");
const base64Input = $("base64Input");
const base64Result = $("base64Result");
const emailInput = $("emailInput");
const emailResult = $("emailResult");
const urlParserInput = $("urlParserInput");
const urlParserResult = $("urlParserResult");
const urlCodecInput = $("urlCodecInput");
const urlCodecResult = $("urlCodecResult");
const ipInput = $("ipInput");
const ipAnalyzerResult = $("ipAnalyzerResult");
const fileHashInput = $("fileHashInput");
const fileHashResult = $("fileHashResult");

let lastTextAnalysisResult = "";
let lastTextAnalysisEnvelope = null;
let generatedPassword = "";
let lastPasswordCheckResult = "";
let lastPasswordCheckEnvelope = null;
let lastPasswordGeneratorEnvelope = null;
let lastClipboardEnvelope = null;
let lastLinkAnalysisResult = "";
let lastLinkAnalysisEnvelope = null;
let lastHashResult = "";
let lastHashEnvelope = null;
let lastBase64Result = "";
let lastBase64Envelope = null;
let lastEmailResult = "";
let lastEmailEnvelope = null;
let lastUrlParserResult = "";
let lastUrlParserEnvelope = null;
let lastUrlCodecResult = "";
let lastUrlCodecEnvelope = null;
let lastIpAnalysisResult = "";
let lastIpAnalysisEnvelope = null;
let lastFileHash = "";
let lastFileHashEnvelope = null;
let lastFileName = "";
let lastFileReport = "";

function sanitize(input) {
  const htmlEntities = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  };

  return String(input).replace(/[&<>"']/g, character => htmlEntities[character]);
}

function codeBlock(value) {
  return `<code>${sanitize(value)}</code>`;
}

function bindClick(id, handler) {
  const element = $(id);
  if (element) element.addEventListener("click", handler);
}

function formatFileSize(bytes) {
  if (bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

function formatDate(timestamp) {
  return new Date(timestamp).toLocaleString();
}

const BASE64_MAX_UTF8_BYTES = 1024 * 1024;
const BASE64_MAX_ENCODED_CHARACTERS = 4 * Math.ceil(BASE64_MAX_UTF8_BYTES / 3);
const BASE64_MAX_RAW_INPUT_CODE_UNITS =
  BASE64_MAX_ENCODED_CHARACTERS + BASE64_MAX_UTF8_BYTES;

function isWellFormedUnicodeText(text) {
  for (let i = 0; i < text.length; i++) {
    const current = text.charCodeAt(i);
    if (current >= 0xD800 && current <= 0xDBFF) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) return false;
      i += 1;
    } else if (current >= 0xDC00 && current <= 0xDFFF) {
      return false;
    }
  }
  return true;
}

function getUtf8ByteLength(text, maxBytes) {
  if (typeof text !== "string") throw new Error("INVALID_UTF8_INPUT");
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new Error("INVALID_UTF8_LIMIT");
  }
  if (text.length > maxBytes) throw new Error("INPUT_TOO_LARGE");
  if (!isWellFormedUnicodeText(text)) throw new Error("INVALID_UTF16_INPUT");

  let byteLength = 0;
  for (let i = 0; i < text.length; i++) {
    const codeUnit = text.charCodeAt(i);
    let codePoint = codeUnit;
    if (codeUnit >= 0xD800 && codeUnit <= 0xDBFF) {
      const low = text.charCodeAt(i + 1);
      codePoint = 0x10000 + ((codeUnit - 0xD800) << 10) + (low - 0xDC00);
      i += 1;
    }

    byteLength += codePoint <= 0x7F ? 1 :
      codePoint <= 0x7FF ? 2 :
        codePoint <= 0xFFFF ? 3 : 4;

    if (byteLength > maxBytes) throw new Error("INPUT_TOO_LARGE");
  }
  return byteLength;
}

function encodeBoundedUtf8Text(text, maxBytes) {
  const expectedByteLength = getUtf8ByteLength(text, maxBytes);
  if (typeof TextEncoder !== "function") {
    throw new Error("TEXT_ENCODER_UNAVAILABLE");
  }
  const bytes = new TextEncoder().encode(text);
  if (bytes.byteLength !== expectedByteLength) {
    throw new Error("UTF8_ENCODING_LENGTH_MISMATCH");
  }
  return bytes;
}

function encodeUnicodeBase64(text) {
  if (typeof text !== "string") throw new Error("INVALID_BASE64_INPUT");
  const bytes = encodeBoundedUtf8Text(text, BASE64_MAX_UTF8_BYTES);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function decodeUnicodeBase64(base64Text) {
  if (typeof base64Text !== "string") {
    throw new Error("INVALID_BASE64_FORMAT");
  }
  if (base64Text.length > BASE64_MAX_RAW_INPUT_CODE_UNITS) {
    throw new Error("INPUT_TOO_LARGE");
  }

  const compact = base64Text.replace(/\s/g, "");
  if (
    !compact ||
    compact.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compact)
  ) {
    throw new Error("INVALID_BASE64_FORMAT");
  }
  if (compact.length > BASE64_MAX_ENCODED_CHARACTERS) {
    throw new Error("INPUT_TOO_LARGE");
  }

  const paddingBytes = compact.endsWith("==") ? 2 : compact.endsWith("=") ? 1 : 0;
  const decodedLength = (compact.length / 4) * 3 - paddingBytes;
  if (decodedLength > BASE64_MAX_UTF8_BYTES) {
    throw new Error("INPUT_TOO_LARGE");
  }

  const binary = atob(compact);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

  // Reject non-canonical padding bits rather than accepting alternate encodings.
  if (btoa(binary) !== compact) throw new Error("NON_CANONICAL_BASE64");
  if (typeof TextDecoder !== "function") {
    throw new Error("TEXT_DECODER_UNAVAILABLE");
  }

  try {
    // ignoreBOM:true preserves a leading U+FEFF as actual user data.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error("INVALID_BASE64_UTF8");
  }
}

function copyTextWithFallback(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.left = "-9999px";
  ta.style.top = "-9999px";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  let copied = false;
  try { copied = document.execCommand("copy"); } catch { copied = false; }
  ta.remove();
  return copied;
}

async function copyLogicalValue(value, resultBox, successMessage) {
  if (!resultBox) return;

  const contracts = window.AbudiToolContracts;
  if (contracts) {
    const outcome = await contracts.captureAsync("clipboard", async () => {
      const text = contracts.validateString(value, {
        tool: "clipboard",
        required: true,
        allowWhitespaceOnly: true,
        requiredCode: "INPUT_REQUIRED"
      });

      let method = "native";
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(text);
        } catch {
          method = "fallback";
          if (!copyTextWithFallback(text)) {
            throw contracts.createError("CLIPBOARD_COPY_FAILED", {
              tool: "clipboard",
              category: "operation"
            });
          }
        }
      } else {
        method = "fallback";
        if (!copyTextWithFallback(text)) {
          throw contracts.createError("CLIPBOARD_COPY_FAILED", {
            tool: "clipboard",
            category: "operation"
          });
        }
      }

      return contracts.validateOutput(
        { copied: true, method },
        value => value !== null &&
          typeof value === "object" &&
          value.copied === true &&
          (value.method === "native" || value.method === "fallback"),
        { tool: "clipboard" }
      );
    }, "CLIPBOARD_COPY_FAILED");

    lastClipboardEnvelope = outcome;
    if (outcome.status === "failure") {
      resultBox.innerHTML += outcome.error.code === "INPUT_REQUIRED"
        ? "<br><br>⚠ Nothing to copy yet. Generate a result first."
        : "<br><br>❌ Copy failed. Please copy manually.";
      return;
    }

    resultBox.innerHTML += "<br><br>✅ " + sanitize(successMessage);
    return;
  }

  // Compatibility path for isolated callers without the shared registry.
  lastClipboardEnvelope = null;
  if (!value) {
    resultBox.innerHTML += "<br><br>⚠ Nothing to copy yet. Generate a result first.";
    return;
  }
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(value);
    } else if (!copyTextWithFallback(value)) {
      throw new Error("CLIPBOARD_COPY_FAILED");
    }
    resultBox.innerHTML += "<br><br>✅ " + sanitize(successMessage);
  } catch {
    if (copyTextWithFallback(value)) {
      resultBox.innerHTML += "<br><br>✅ " + sanitize(successMessage);
    } else {
      resultBox.innerHTML += "<br><br>❌ Copy failed. Please copy manually.";
    }
  }
}

// ===== Text Analyzer Pro =====
const TEXT_ANALYZER_MAX_CODE_POINTS = 5000;

function measureTextMetrics(rawText) {
  if (!isWellFormedUnicodeText(rawText)) {
    throw new Error("INVALID_UTF16_INPUT");
  }
  const codePoints = Array.from(rawText);
  return {
    characters: codePoints.length,
    utf16CodeUnits: rawText.length,
    words: rawText.trim().split(/\s+/u).length,
    numbers: (rawText.match(/\p{N}/gu) || []).length,
    symbols: (rawText.match(/[\p{P}\p{S}]/gu) || []).length,
    lines: rawText.split(/\r\n|\r|\n/).length,
    spaces: (rawText.match(/\s/gu) || []).length,
    characterUnit: "unicode-code-points",
    wordUnit: "whitespace-separated-tokens",
    numberUnit: "unicode-number-code-points",
    symbolUnit: "unicode-punctuation-and-symbol-code-points",
    lineUnit: "crlf-cr-lf-separated-segments",
    whitespaceUnit: "unicode-whitespace-code-points",
    normalization: "none"
  };
}

function isTextAnalysisOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    ["characters", "utf16CodeUnits", "words", "numbers", "symbols", "lines", "spaces"]
      .every(key => Number.isSafeInteger(value[key]) && value[key] >= 0) &&
    value.characters <= TEXT_ANALYZER_MAX_CODE_POINTS &&
    value.characterUnit === "unicode-code-points" &&
    value.wordUnit === "whitespace-separated-tokens" &&
    value.numberUnit === "unicode-number-code-points" &&
    value.symbolUnit === "unicode-punctuation-and-symbol-code-points" &&
    value.lineUnit === "crlf-cr-lf-separated-segments" &&
    value.whitespaceUnit === "unicode-whitespace-code-points" &&
    value.normalization === "none";
}

function renderTextAnalysis(metrics) {
  const {
    characters,
    utf16CodeUnits,
    words,
    numbers,
    symbols,
    lines,
    spaces
  } = metrics;

  lastTextAnalysisResult = [
    "Text Analysis",
    "Characters (Unicode code points): " + characters,
    "UTF-16 Code Units: " + utf16CodeUnits,
    "Words (whitespace-separated tokens): " + words,
    "Numbers (Unicode number code points): " + numbers,
    "Symbols (Unicode punctuation/symbol code points): " + symbols,
    "Lines (CRLF/CR/LF-separated segments): " + lines,
    "Whitespace code points: " + spaces,
    "Normalization: None"
  ].join("\n");

  textAnalyzerResult.textContent = [
    "📝 Text Analysis",
    "Characters: " + characters,
    "UTF-16 Code Units: " + utf16CodeUnits,
    "Words: " + words,
    "Numbers: " + numbers,
    "Symbols: " + symbols,
    "Lines: " + lines,
    "Whitespace: " + spaces,
    "",
    "Counting rules:",
    "• Characters count Unicode code points, not UTF-16 units or grapheme clusters.",
    "• Words are whitespace-separated tokens, not language-aware linguistic words.",
    "• No Unicode normalization is applied; original text is analyzed unchanged."
  ].join("\n");
}

function analyzeText() {
  // Preserve exact input: whitespace, line endings and normalization form are part of the analyzed data.
  const rawText = textInput.value;
  textAnalyzerResult.style.whiteSpace = "pre-line";

  const contracts = window.AbudiToolContracts;
  let metrics;

  if (contracts) {
    const outcome = contracts.capture("text-analyzer", () => {
      const validatedText = contracts.validateString(rawText, {
        tool: "text-analyzer",
        required: true,
        maxCodePoints: TEXT_ANALYZER_MAX_CODE_POINTS,
        requiredCode: "TEXT_INPUT_REQUIRED",
        lengthCode: "TEXT_INPUT_TOO_LONG"
      });
      return contracts.validateOutput(
        measureTextMetrics(validatedText),
        isTextAnalysisOutput,
        { tool: "text-analyzer" }
      );
    }, "TEXT_ANALYSIS_FAILED");

    lastTextAnalysisEnvelope = outcome;
    if (outcome.status === "failure") {
      lastTextAnalysisResult = "";
      textAnalyzerResult.textContent = outcome.error.code === "TEXT_INPUT_REQUIRED"
        ? "⚠ Please enter text first."
        : outcome.error.code === "TEXT_INPUT_TOO_LONG"
          ? "⚠ Text is too long. Maximum supported length is 5000 Unicode code points."
          : outcome.error.code === "INVALID_UTF16_INPUT"
            ? "⚠ Text contains an unpaired UTF-16 surrogate and is not well-formed Unicode."
            : "❌ Text analysis failed. Please review the input and try again.";
      return;
    }
    metrics = outcome.data;
  } else {
    // Backward-compatible fallback for isolated legacy test harnesses.
    // Do not retain an envelope produced by an earlier contract-enabled run.
    lastTextAnalysisEnvelope = null;
    if (!rawText.trim()) {
      textAnalyzerResult.textContent = "⚠ Please enter text first.";
      lastTextAnalysisResult = "";
      return;
    }
    if (!isWellFormedUnicodeText(rawText)) {
      textAnalyzerResult.textContent = "⚠ Text contains an unpaired UTF-16 surrogate and is not well-formed Unicode.";
      lastTextAnalysisResult = "";
      return;
    }
    if (Array.from(rawText).length > TEXT_ANALYZER_MAX_CODE_POINTS) {
      textAnalyzerResult.textContent = "⚠ Text is too long. Maximum supported length is 5000 Unicode code points.";
      lastTextAnalysisResult = "";
      return;
    }
    metrics = measureTextMetrics(rawText);
    if (!isTextAnalysisOutput(metrics)) {
      textAnalyzerResult.textContent = "❌ Text analysis failed. Please review the input and try again.";
      lastTextAnalysisResult = "";
      return;
    }
  }

  renderTextAnalysis(metrics);
}

function clearTextAnalysisResult() {
  textInput.value = "";
  textAnalyzerResult.textContent = "Waiting for text input...";
  lastTextAnalysisResult = "";
  lastTextAnalysisEnvelope = null;
}
// ===== Password Checker Pro =====
const PASSWORD_CHECKER_MAX_CODE_POINTS = 1024;
const KNOWN_WEAK_PASSWORD_EXAMPLES = new Set([
  "password",
  "password1",
  "password123",
  "123456",
  "12345678",
  "123456789",
  "qwerty",
  "qwerty123",
  "letmein",
  "admin",
  "welcome",
  "iloveyou"
]);

function handlePasswordInputChange() {
  lastPasswordCheckResult = "";
  lastPasswordCheckEnvelope = null;
  passwordCheckerResult.textContent = "Password changed. Run the check again.";
}

function inspectPasswordQuality(password) {
  const characters = Array.from(password);
  const length = characters.length;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumbers = /\d/.test(password);
  const hasSymbols = /[^\p{L}\p{N}\s]/u.test(password);
  const normalized = password.toLowerCase();
  const isRepeatedCharacter = characters.length > 1 &&
    characters.every(character => character === characters[0]);
  const isKnownWeakExample = KNOWN_WEAK_PASSWORD_EXAMPLES.has(normalized) ||
    /^(?:password|qwerty|letmein|admin|welcome)[0-9!@#$]*$/i.test(password);
  const isSimpleSequence = /^(?:0123456789|1234567890|abcdefghijklmnopqrstuvwxyz|qwertyuiop)$/i.test(password);
  const hasPredictablePattern = isRepeatedCharacter || isKnownWeakExample || isSimpleSequence;

  const status = hasPredictablePattern
    ? "⚠ Predictable pattern detected"
    : length < 8
      ? "❌ Very short"
      : length < 15
        ? "⚠ Below 15-character single-factor benchmark"
        : "✅ 15+ characters (length indicator only)";

  const advice = hasPredictablePattern
    ? "Avoid repeated characters, keyboard sequences, and well-known weak examples. Choose a unique passphrase."
    : length < 15
      ? "Consider a longer, unique passphrase. NIST sets a 15-character minimum for passwords used as a single authentication factor; multi-factor contexts have a different minimum."
      : "This length is a useful indicator, not proof of strength. Use a unique password and avoid reuse. This tool does not check breached-password databases.";

  const observations = [
    "15+ characters: " + (length >= 15 ? "Yes" : "No"),
    "Lowercase letters present: " + (hasLower ? "Yes" : "No"),
    "Uppercase letters present: " + (hasUpper ? "Yes" : "No"),
    "Numbers present: " + (hasNumbers ? "Yes" : "No"),
    "Symbols present: " + (hasSymbols ? "Yes" : "No"),
    "Predictable pattern detected: " + (hasPredictablePattern ? "Yes" : "No")
  ];

  return {
    length,
    hasLower,
    hasUpper,
    hasNumbers,
    hasSymbols,
    hasPredictablePattern,
    status,
    advice,
    observations
  };
}

function isPasswordCheckerOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    Number.isSafeInteger(value.length) &&
    value.length >= 0 &&
    value.length <= PASSWORD_CHECKER_MAX_CODE_POINTS &&
    typeof value.hasLower === "boolean" &&
    typeof value.hasUpper === "boolean" &&
    typeof value.hasNumbers === "boolean" &&
    typeof value.hasSymbols === "boolean" &&
    typeof value.hasPredictablePattern === "boolean" &&
    typeof value.status === "string" &&
    typeof value.advice === "string" &&
    Array.isArray(value.observations) &&
    value.observations.length === 6 &&
    value.observations.every(item => typeof item === "string") &&
    !Object.prototype.hasOwnProperty.call(value, "password");
}

function renderPasswordCheckResult(result) {
  const { length, hasPredictablePattern, status, advice, observations } = result;

  lastPasswordCheckResult = [
    "Password Quality Check",
    "Assessment: " + status,
    "Length: " + length + " Unicode characters",
    observations.join("\n"),
    "Advice: " + advice,
    "Limitations: Local heuristic only; no breach database lookup and no guarantee of account security."
  ].join("\n");

  passwordCheckerResult.innerHTML =
    "🔐 Password Quality Check<br><br><b>Assessment:</b> " + sanitize(status) +
    "<br><b>Length:</b> " + length + " Unicode characters" +
    "<br><br><b>Observations (not a composition score):</b><br>" +
    observations.slice(0, 5).map(item => sanitize(item)).join("<br>") +
    "<br><br><b>Predictable pattern:</b> " +
    (hasPredictablePattern ? "⚠ Detected" : "No listed pattern detected") +
    "<br><br><b>Advice:</b> " + sanitize(advice) +
    "<br><br><small>Local heuristic only. No breached-password database lookup; a positive result does not prove a password is safe.</small>";
}

function showPasswordCheckFailure(code) {
  lastPasswordCheckResult = "";
  if (code === "INPUT_REQUIRED") {
    passwordCheckerResult.textContent = "⚠ Please enter a password first.";
  } else if (code === "PASSWORD_TOO_LONG") {
    passwordCheckerResult.textContent = "⚠ Password is too long for this local check. Maximum supported length is 1,024 Unicode characters.";
  } else if (code === "INVALID_UTF16_INPUT") {
    passwordCheckerResult.textContent = "⚠ Password contains an unpaired UTF-16 surrogate and is not well-formed Unicode.";
  } else {
    passwordCheckerResult.textContent = "❌ Password check failed. Please review the input and try again.";
  }
}

function checkPassword() {
  const rawPassword = passwordInput.value;
  const contracts = window.AbudiToolContracts;
  let assessment;

  if (contracts) {
    const outcome = contracts.capture("password-checker", () => {
      // Bound work before validateString performs its Unicode code-point scan.
      if (rawPassword.length > PASSWORD_CHECKER_MAX_CODE_POINTS * 2) {
        throw contracts.createError("PASSWORD_TOO_LONG", {
          tool: "password-checker",
          category: "validation"
        });
      }
      const password = contracts.validateString(rawPassword, {
        tool: "password-checker",
        required: true,
        allowWhitespaceOnly: true,
        maxCodePoints: PASSWORD_CHECKER_MAX_CODE_POINTS,
        requiredCode: "INPUT_REQUIRED",
        lengthCode: "PASSWORD_TOO_LONG"
      });
      if (!isWellFormedUnicodeText(password)) {
        throw contracts.createError("INVALID_UTF16_INPUT", {
          tool: "password-checker",
          category: "validation"
        });
      }
      return contracts.validateOutput(
        inspectPasswordQuality(password),
        isPasswordCheckerOutput,
        { tool: "password-checker" }
      );
    }, "PASSWORD_CHECK_FAILED");

    lastPasswordCheckEnvelope = outcome;
    if (outcome.status === "failure") {
      showPasswordCheckFailure(outcome.error.code);
      return;
    }
    assessment = outcome.data;
  } else {
    lastPasswordCheckEnvelope = null;
    if (!rawPassword) {
      showPasswordCheckFailure("INPUT_REQUIRED");
      return;
    }
    if (
      rawPassword.length > PASSWORD_CHECKER_MAX_CODE_POINTS * 2 ||
      Array.from(rawPassword).length > PASSWORD_CHECKER_MAX_CODE_POINTS
    ) {
      showPasswordCheckFailure("PASSWORD_TOO_LONG");
      return;
    }
    if (!isWellFormedUnicodeText(rawPassword)) {
      showPasswordCheckFailure("INVALID_UTF16_INPUT");
      return;
    }
    assessment = inspectPasswordQuality(rawPassword);
  }

  renderPasswordCheckResult(assessment);
}

function clearPasswordCheckResult() {
  passwordInput.value = "";
  passwordCheckerResult.textContent = "Waiting for password input...";
  lastPasswordCheckResult = "";
  lastPasswordCheckEnvelope = null;
}
// ===== Password Generator Pro =====
function secureRandomIndex(max) {
  if (!Number.isSafeInteger(max) || max < 1 || max > 256) {
    throw new Error("INVALID_RANDOM_BOUND");
  }

  const cryptoProvider = globalThis.crypto;
  if (!cryptoProvider || typeof cryptoProvider.getRandomValues !== "function") {
    throw new Error("SECURE_RANDOM_UNAVAILABLE");
  }

  // Rejection sampling avoids modulo bias.
  const limit = Math.floor(256 / max) * max;
  const sample = new Uint8Array(1);
  for (let attempts = 0; attempts < 128; attempts++) {
    cryptoProvider.getRandomValues(sample);
    if (sample[0] < limit) return sample[0] % max;
  }
  throw new Error("SECURE_RANDOM_FAILED");
}

function secureShuffle(value) {
  const chars = value.split("");
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function createSecurePassword(len) {
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const numbers = "0123456789";
  const symbols = "!@#$%^&*()_+-=[]{}|;:,.<>/?";
  const all = lower + upper + numbers + symbols;
  const required = [
    lower[secureRandomIndex(lower.length)],
    upper[secureRandomIndex(upper.length)],
    numbers[secureRandomIndex(numbers.length)],
    symbols[secureRandomIndex(symbols.length)]
  ];
  let pass = required.join("");
  for (let i = pass.length; i < len; i++) {
    pass += all[secureRandomIndex(all.length)];
  }
  return secureShuffle(pass);
}

function isPasswordGeneratorOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    Number.isSafeInteger(value.length) &&
    value.length >= 8 &&
    value.length <= 64 &&
    value.requiredCharacterClasses === 4 &&
    value.randomSource === "crypto.getRandomValues";
}

function renderGeneratedPassword(password, len) {
  generatedPassword = password;
  passwordGeneratorResult.replaceChildren();
  passwordGeneratorResult.style.whiteSpace = "pre-wrap";
  passwordGeneratorResult.append(
    document.createTextNode(
      "🎲 Generated Password\n\nLength: " + len +
      " characters\nContains: Uppercase, lowercase, numbers, symbols\n\nPassword:\n"
    )
  );
  const passwordOutput = document.createElement("code");
  passwordOutput.className = "generated-password";
  passwordOutput.textContent = generatedPassword;
  passwordGeneratorResult.append(passwordOutput);
}

function generatePassword() {
  const requestedLength = Number.parseInt(passwordLength.value, 10);
  const len = Number.isInteger(requestedLength) && requestedLength >= 8 && requestedLength <= 64
    ? requestedLength
    : 12;
  const contracts = window.AbudiToolContracts;
  let candidate = "";

  if (contracts) {
    const outcome = contracts.capture("password-generator", () => {
      contracts.validateInteger(len, {
        min: 8,
        max: 64,
        tool: "password-generator"
      });
      candidate = createSecurePassword(len);
      return contracts.validateOutput(
        {
          length: len,
          requiredCharacterClasses: 4,
          randomSource: "crypto.getRandomValues"
        },
        isPasswordGeneratorOutput,
        { tool: "password-generator" }
      );
    }, "PASSWORD_GENERATION_FAILED");

    lastPasswordGeneratorEnvelope = outcome;
    if (outcome.status === "failure") {
      generatedPassword = "";
      passwordGeneratorResult.textContent =
        "❌ Secure password generation is unavailable in this browser. No password was generated.";
      return;
    }
  } else {
    lastPasswordGeneratorEnvelope = null;
    try {
      candidate = createSecurePassword(len);
    } catch {
      generatedPassword = "";
      passwordGeneratorResult.textContent =
        "❌ Secure password generation is unavailable in this browser. No password was generated.";
      return;
    }
  }

  // Secret material stays outside the shared envelope.
  renderGeneratedPassword(candidate, len);
}
function clearPasswordResult() {
  generatedPassword = "";
  lastPasswordGeneratorEnvelope = null;
  passwordGeneratorResult.textContent = "Waiting for password generation...";
}

// ===== Link Analyzer Pro =====
const SENSITIVE_LINK_PARAMETER_NAMES = new Set([
  "access_token",
  "accesstoken",
  "token",
  "refresh_token",
  "refreshtoken",
  "id_token",
  "client_secret",
  "api_key",
  "apikey",
  "api-key",
  "password",
  "passwd",
  "secret",
  "sessionid",
  "authorization",
  "signature",
  "sig",
  "x-amz-signature",
  "x-amz-credential",
  "x-amz-security-token"
]);

function redactLinkUrlParameters(component) {
  if (!component) return { value: component, redacted: false };

  const prefix = component[0] === "?" || component[0] === "#"
    ? component[0]
    : "";
  const body = prefix ? component.slice(1) : component;
  let redacted = false;

  const safeBody = body.split("&").map(segment => {
    const separator = segment.indexOf("=");
    const rawName = separator === -1 ? segment : segment.slice(0, separator);
    let decodedName = rawName;

    try {
      decodedName = decodeURIComponent(rawName.replace(/\+/g, " "));
    } catch {
      // Keep malformed parameter names unchanged; do not reinterpret their values.
    }

    const normalizedName = decodedName.toLowerCase().replace(/\[\]$/, "");
    if (!SENSITIVE_LINK_PARAMETER_NAMES.has(normalizedName)) {
      return segment;
    }

    redacted = true;
    return rawName + "=[REDACTED]";
  }).join("&");

  return { value: prefix + safeBody, redacted };
}

function inspectLinkAddress(input) {
  const isHttpUrl = /^https?:\/\//i.test(input);
  const isBareHostWithPort = /^[^/:?#\s]+:\d+(?:[/?#]|$)/.test(input);
  const hasExplicitScheme = /^[a-z][a-z0-9+.-]*:/i.test(input) && !isBareHostWithPort;
  if (hasExplicitScheme && !isHttpUrl) {
    throw new Error("UNSUPPORTED_URL_SCHEME");
  }

  const normalizedInput = isHttpUrl ? input : "https://" + input;
  let parsed;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    throw new Error("INVALID_URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("UNSUPPORTED_URL_SCHEME");
  }
  if (!parsed.hostname) {
    throw new Error("MISSING_HOSTNAME");
  }

  const hostname = parsed.hostname;
  const protocol = parsed.protocol;
  const path = parsed.pathname || "/";
  const isHttps = protocol === "https:";
  const hasCredentials = Boolean(parsed.username || parsed.password);

  // Never place URL credentials or known secret-bearing parameter values in
  // the rendered report, result envelope, or copied logical result.
  const safeUrl = new URL(parsed.href);
  safeUrl.username = "";
  safeUrl.password = "";

  const safeQuery = redactLinkUrlParameters(parsed.search);
  const safeFragment = redactLinkUrlParameters(parsed.hash);
  safeUrl.search = safeQuery.value;
  safeUrl.hash = safeFragment.value;

  const hasSensitiveParameters = safeQuery.redacted || safeFragment.redacted;
  const displayInput = hasCredentials || hasSensitiveParameters
    ? "[URL contains sensitive data; redacted]"
    : input;
  const query = safeUrl.search || "None";

  const suspiciousKeywords = [
    "login",
    "verify",
    "update",
    "account",
    "bank",
    "free",
    "gift",
    "password",
    "wallet"
  ];
  const lowerInput = input.toLowerCase();
  const hasSuspiciousKeyword = suspiciousKeywords.some(
    keyword => lowerInput.includes(keyword)
  );
  const hasLongHost = hostname.length > 40;
  const hasManySubdomains = hostname.split(".").length > 4;
  const hasSingleLabelHost = !hostname.includes(".");
  const hasNonStandardPort = Boolean(parsed.port);
  const indicators = {
    https: isHttps,
    embeddedCredentials: hasCredentials,
    sensitiveParameters: hasSensitiveParameters,
    suspiciousKeywords: hasSuspiciousKeyword,
    longHostname: hasLongHost,
    manySubdomains: hasManySubdomains,
    singleLabelHostname: hasSingleLabelHost,
    nonStandardPort: hasNonStandardPort
  };
  const hasIndicators = !isHttps ||
    hasCredentials ||
    hasSensitiveParameters ||
    hasSuspiciousKeyword ||
    hasLongHost ||
    hasManySubdomains ||
    hasSingleLabelHost ||
    hasNonStandardPort;
  const riskLevel = hasIndicators
    ? "⚠ Potentially suspicious indicators"
    : "ℹ No obvious heuristic indicators";
  const advice = hasIndicators
    ? "Review the address carefully. These are structural heuristics, not a malware or reputation verdict."
    : "No listed structural indicators were detected. This does not establish that the destination is trustworthy or safe.";

  return {
    originalInput: displayInput,
    normalizedUrl: safeUrl.href,
    protocol,
    hostname,
    path,
    query,
    riskLevel,
    advice,
    indicators
  };
}

function isLinkAnalysisOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    typeof value.originalInput === "string" &&
    typeof value.normalizedUrl === "string" &&
    typeof value.protocol === "string" &&
    typeof value.hostname === "string" &&
    typeof value.path === "string" &&
    typeof value.query === "string" &&
    typeof value.riskLevel === "string" &&
    typeof value.advice === "string" &&
    value.indicators !== null &&
    typeof value.indicators === "object" &&
    Object.values(value.indicators).every(flag => typeof flag === "boolean");
}

function renderLinkAnalysis(analysis) {
  const flags = analysis.indicators;
  const isHttps = flags.https;
  const hasCredentials = flags.embeddedCredentials;
  const hasSensitiveParameters = flags.sensitiveParameters;
  const hasSuspiciousKeyword = flags.suspiciousKeywords;
  const hasLongHost = flags.longHostname;
  const hasManySubdomains = flags.manySubdomains;
  const hasSingleLabelHost = flags.singleLabelHostname;
  const hasNonStandardPort = flags.nonStandardPort;

  lastLinkAnalysisResult = [
    "Link Analysis",
    "Assessment: " + analysis.riskLevel,
    "Original Input: " + analysis.originalInput,
    "Normalized URL: " + analysis.normalizedUrl,
    "Protocol: " + analysis.protocol,
    "Hostname: " + analysis.hostname,
    "Path: " + analysis.path,
    "Query: " + analysis.query,
    "HTTPS: " + (isHttps ? "Yes" : "No"),
    "Embedded Credentials: " + (hasCredentials ? "Yes" : "No"),
    "Sensitive URL Parameters: " + (hasSensitiveParameters ? "Yes (values redacted)" : "No"),
    "Suspicious Keywords: " + (hasSuspiciousKeyword ? "Yes" : "No"),
    "Long Hostname: " + (hasLongHost ? "Yes" : "No"),
    "Many Subdomains: " + (hasManySubdomains ? "Yes" : "No"),
    "Single-label Host: " + (hasSingleLabelHost ? "Yes" : "No"),
    "Non-standard Port: " + (hasNonStandardPort ? "Yes" : "No"),
    "Advice: " + analysis.advice,
    "Limitations: No DNS, redirect, content, malware, or domain-reputation lookup."
  ].join("\n");

  linkAnalyzerResult.innerHTML = [
    "🔗 Link Analysis",
    "<b>Assessment:</b> " + sanitize(analysis.riskLevel),
    "<b>Original Input:</b> " + sanitize(analysis.originalInput),
    "<b>Normalized URL:</b> " + sanitize(analysis.normalizedUrl),
    "<b>Protocol:</b> " + sanitize(analysis.protocol),
    "<b>Hostname:</b> " + sanitize(analysis.hostname),
    "<b>Path:</b> " + sanitize(analysis.path),
    "<b>Query:</b> " + sanitize(analysis.query),
    "<br><b>Structural checks:</b>",
    (isHttps ? "✅" : "⚠") + " HTTPS",
    (hasCredentials ? "⚠" : "✅") + " Embedded credentials",
    (hasSensitiveParameters ? "⚠" : "✅") + " Sensitive URL parameters (values redacted)",
    (hasSuspiciousKeyword ? "⚠" : "✅") + " Suspicious keywords",
    (hasLongHost ? "⚠" : "✅") + " Hostname length",
    (hasManySubdomains ? "⚠" : "✅") + " Subdomain count",
    (hasSingleLabelHost ? "⚠" : "✅") + " Single-label hostname",
    (hasNonStandardPort ? "⚠" : "✅") + " Non-standard port",
    "<br><b>Advice:</b> " + sanitize(analysis.advice),
    "<br><small>Heuristic only. No DNS, redirect, page-content, malware, or domain-reputation lookup. No result proves a URL is safe.</small>"
  ].join("<br>");
}

function analyzeLink() {
  const rawInput = linkInput.value;
  const contracts = window.AbudiToolContracts;
  let analysis;

  if (contracts) {
    const outcome = contracts.capture("link-analyzer", () => {
      const input = contracts.validateString(rawInput, {
        tool: "link-analyzer",
        required: true,
        requiredCode: "INPUT_REQUIRED",
        trim: true
      });
      const data = inspectLinkAddress(input);
      return contracts.validateOutput(data, isLinkAnalysisOutput, {
        tool: "link-analyzer"
      });
    }, "LINK_ANALYSIS_FAILED");

    lastLinkAnalysisEnvelope = outcome;
    if (outcome.status === "failure") {
      lastLinkAnalysisResult = "";
      linkAnalyzerResult.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter a URL or domain first."
        : "❌ Invalid URL or unsupported URL scheme. Only HTTP and HTTPS links are supported.";
      return;
    }

    analysis = outcome.data;
  } else {
    // Compatibility path preserves the previous behavior without the registry.
    lastLinkAnalysisEnvelope = null;
    const input = rawInput.trim();
    if (!input) {
      linkAnalyzerResult.textContent = "⚠ Please enter a URL or domain first.";
      lastLinkAnalysisResult = "";
      return;
    }
    try {
      analysis = inspectLinkAddress(input);
    } catch {
      linkAnalyzerResult.textContent = "❌ Invalid URL or unsupported URL scheme. Only HTTP and HTTPS links are supported.";
      lastLinkAnalysisResult = "";
      return;
    }
  }

  renderLinkAnalysis(analysis);
}

function clearLinkAnalysisResult() {
  linkInput.value = "";
  linkAnalyzerResult.textContent = "Waiting for link input...";
  lastLinkAnalysisResult = "";
  lastLinkAnalysisEnvelope = null;
}

// ===== Hash Generator Pro =====
const HASH_GENERATOR_MAX_BYTES = 1024 * 1024;
const HASH_GENERATOR_ALGORITHMS = new Set(["SHA-1", "SHA-256"]);
let hashRequestId = 0;

function invalidateHashRequest(message) {
  hashRequestId += 1;
  lastHashResult = "";
  lastHashEnvelope = null;
  if (message) hashResult.textContent = message;
}

function handleHashInputChange() {
  invalidateHashRequest(hashInput.value ? "Input changed. Generate a new hash to continue." : "Waiting for hash input...");
}

function handleHashAlgorithmChange() {
  invalidateHashRequest("Hash algorithm changed. Generate a new hash to continue.");
}

function createHashGeneratorError(code, contracts, category) {
  return contracts
    ? contracts.createError(code, { tool: "hash-generator", category })
    : new Error(code);
}

function isHashGeneratorOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    HASH_GENERATOR_ALGORITHMS.has(value.algorithm) &&
    Number.isSafeInteger(value.inputLength) &&
    value.inputLength >= 0 &&
    Number.isSafeInteger(value.inputBytes) &&
    value.inputBytes >= 0 &&
    typeof value.digest === "string" &&
    /^[a-f0-9]+$/.test(value.digest) &&
    value.digest.length === (value.algorithm === "SHA-1" ? 40 : 64);
}

async function computeHashOutput(rawInput, rawAlgorithm, contracts) {
  const input = contracts
    ? contracts.validateString(rawInput, {
        tool: "hash-generator",
        required: true,
        allowWhitespaceOnly: true,
        requiredCode: "INPUT_REQUIRED"
      })
    : rawInput;

  if (typeof input !== "string" || input.length === 0) {
    throw createHashGeneratorError("INPUT_REQUIRED", contracts, "validation");
  }

  const algorithm = contracts
    ? contracts.validateOneOf(
        rawAlgorithm,
        Array.from(HASH_GENERATOR_ALGORITHMS),
        { tool: "hash-generator", code: "UNSUPPORTED_HASH_ALGORITHM" }
      )
    : rawAlgorithm;

  if (!HASH_GENERATOR_ALGORITHMS.has(algorithm)) {
    throw createHashGeneratorError("UNSUPPORTED_HASH_ALGORITHM", contracts, "unsupported");
  }

  let data;
  try {
    data = encodeBoundedUtf8Text(input, HASH_GENERATOR_MAX_BYTES);
  } catch (error) {
    const code = error && typeof error.message === "string"
      ? error.message
      : "HASH_INPUT_ENCODING_FAILED";
    const category = code === "INPUT_TOO_LARGE" || code === "INVALID_UTF16_INPUT"
      ? "validation"
      : "unavailable";
    throw createHashGeneratorError(code, contracts, category);
  }

  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || !cryptoApi.subtle || typeof cryptoApi.subtle.digest !== "function") {
    throw createHashGeneratorError("CRYPTO_UNAVAILABLE", contracts, "unavailable");
  }

  const hashBuffer = await cryptoApi.subtle.digest(algorithm, data);
  const hashBytes = new Uint8Array(hashBuffer);
  const expectedDigestBytes = algorithm === "SHA-1" ? 20 : 32;
  if (hashBytes.byteLength !== expectedDigestBytes) {
    throw createHashGeneratorError("OUTPUT_HASH_LENGTH_INVALID", contracts, "contract");
  }

  const digest = Array.from(hashBytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");

  const output = {
    algorithm,
    inputLength: Array.from(input).length,
    inputBytes: data.byteLength,
    digest
  };

  return contracts
    ? contracts.validateOutput(output, isHashGeneratorOutput, { tool: "hash-generator" })
    : output;
}

function renderHashOutput(output) {
  lastHashResult = output.digest;
  hashResult.innerHTML =
    "🔐 Hash Generated<br><br><b>Algorithm:</b> " + sanitize(output.algorithm) +
    "<br><b>Input Length:</b> " + output.inputLength +
    " characters<br><b>Input Size:</b> " + output.inputBytes +
    " UTF-8 bytes<br><br><b>Hash:</b><br><br>" + codeBlock(output.digest);
}

function showHashFailure(code) {
  lastHashResult = "";
  if (code === "INPUT_REQUIRED") {
    hashResult.textContent = "⚠ Please enter text to hash first.";
  } else if (code === "UNSUPPORTED_HASH_ALGORITHM") {
    hashResult.textContent = "❌ Unsupported hash algorithm.";
  } else if (code === "INPUT_TOO_LARGE") {
    hashResult.textContent = "⚠ Input is too large. Maximum supported size is 1 MiB of UTF-8 data.";
  } else if (code === "INVALID_UTF16_INPUT") {
    hashResult.textContent = "❌ Text contains an unpaired UTF-16 surrogate and cannot be hashed as UTF-8.";
  } else if (code === "CRYPTO_UNAVAILABLE" || code === "TEXT_ENCODER_UNAVAILABLE") {
    hashResult.textContent = "❌ Hash generation is unavailable in this browser context. Open Abudi over HTTPS or use a browser that supports Web Crypto.";
  } else {
    hashResult.textContent = "❌ Hash generation failed. The browser cryptographic operation could not be completed.";
  }
}

async function generateHash() {
  const requestId = ++hashRequestId;
  const rawInput = hashInput.value;
  const rawAlgorithm = hashType.value;
  const contracts = window.AbudiToolContracts;

  lastHashResult = "";
  lastHashEnvelope = null;
  hashResult.textContent = "⏳ Generating hash locally...";

  if (contracts) {
    const outcome = await contracts.captureAsync(
      "hash-generator",
      () => computeHashOutput(rawInput, rawAlgorithm, contracts),
      "HASH_GENERATION_FAILED"
    );

    // Stale work must never replace the current UI or result envelope.
    if (requestId !== hashRequestId) return;

    lastHashEnvelope = outcome;
    if (outcome.status === "failure") {
      showHashFailure(outcome.error.code);
      return;
    }

    renderHashOutput(outcome.data);
    return;
  }

  // Compatibility path for isolated callers that do not load shared contracts.
  try {
    const output = await computeHashOutput(rawInput, rawAlgorithm, null);
    if (requestId !== hashRequestId) return;
    renderHashOutput(output);
  } catch (error) {
    if (requestId !== hashRequestId) return;
    const code = error && typeof error.message === "string"
      ? error.message
      : "HASH_GENERATION_FAILED";
    showHashFailure(code);
  }
}

function clearHashResult() {
  invalidateHashRequest("Waiting for hash input...");
  hashInput.value = "";
}

// ===== Base64 Encoder / Decoder Pro =====
function encodeBase64() {
  // Whitespace is valid data and must not be trimmed from the input.
  const text = base64Input.value;
  const contracts = window.AbudiToolContracts;
  let encoded;

  if (contracts) {
    const outcome = contracts.capture("base64", () => {
      const validatedText = contracts.validateString(text, {
        tool: "base64",
        required: true,
        allowWhitespaceOnly: true,
        requiredCode: "INPUT_REQUIRED",
        maxCodePoints: BASE64_MAX_UTF8_BYTES,
        lengthCode: "INPUT_TOO_LARGE"
      });
      const data = {
        encoded: encodeUnicodeBase64(validatedText)
      };
      return contracts.validateOutput(
        data,
        value => value !== null &&
          typeof value === "object" &&
          typeof value.encoded === "string",
        { tool: "base64" }
      );
    }, "BASE64_ENCODE_FAILED");

    lastBase64Envelope = outcome;
    if (outcome.status === "failure") {
      lastBase64Result = "";
      base64Result.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter text to encode first."
        : outcome.error.code === "INPUT_TOO_LARGE"
          ? "⚠ Base64 text is too large. Maximum supported UTF-8 payload is 1 MiB."
          : outcome.error.code === "INVALID_UTF16_INPUT"
            ? "❌ Text contains an unpaired UTF-16 surrogate and cannot be encoded as UTF-8."
            : "❌ Failed to encode Base64.";
      return;
    }
    encoded = outcome.data.encoded;
  } else {
    // Compatibility path for isolated callers that do not load the contract module.
    lastBase64Envelope = null;
    if (text.length === 0) {
      base64Result.textContent = "⚠ Please enter text to encode first.";
      lastBase64Result = "";
      return;
    }
    try {
      encoded = encodeUnicodeBase64(text);
    } catch (error) {
      base64Result.textContent = error && error.message === "INPUT_TOO_LARGE"
        ? "⚠ Base64 text is too large. Maximum supported UTF-8 payload is 1 MiB."
        : error && error.message === "INVALID_UTF16_INPUT"
          ? "❌ Text contains an unpaired UTF-16 surrogate and cannot be encoded as UTF-8."
          : "❌ Failed to encode Base64.";
      lastBase64Result = "";
      return;
    }
  }

  lastBase64Result = encoded;
  base64Result.innerHTML = `🔢 Base64 Encoded<br><br>${codeBlock(encoded)}`;
}

function decodeBase64() {
  const text = base64Input.value;
  const contracts = window.AbudiToolContracts;
  let decoded;

  if (contracts) {
    const outcome = contracts.capture("base64", () => {
      if (text.length > BASE64_MAX_RAW_INPUT_CODE_UNITS) {
        throw contracts.createError("INPUT_TOO_LARGE", {
          tool: "base64",
          category: "validation"
        });
      }
      const validatedText = contracts.validateString(text, {
        tool: "base64",
        required: true,
        requiredCode: "INPUT_REQUIRED",
        maxCodePoints: BASE64_MAX_RAW_INPUT_CODE_UNITS,
        lengthCode: "INPUT_TOO_LARGE"
      });
      const data = {
        decoded: decodeUnicodeBase64(validatedText)
      };
      return contracts.validateOutput(
        data,
        value => value !== null &&
          typeof value === "object" &&
          typeof value.decoded === "string",
        { tool: "base64" }
      );
    }, "BASE64_DECODE_FAILED");

    lastBase64Envelope = outcome;
    if (outcome.status === "failure") {
      lastBase64Result = "";
      base64Result.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter Base64 text to decode first."
        : outcome.error.code === "INPUT_TOO_LARGE"
          ? "⚠ Base64 text is too large. Maximum supported decoded UTF-8 payload is 1 MiB."
          : "❌ Invalid Base64 or malformed UTF-8 text.";
      return;
    }
    decoded = outcome.data.decoded;
  } else {
    // Compatibility path preserves the established whitespace-only empty-input behavior.
    lastBase64Envelope = null;
    if (!text.trim()) {
      base64Result.textContent = "⚠ Please enter Base64 text to decode first.";
      lastBase64Result = "";
      return;
    }
    try {
      decoded = decodeUnicodeBase64(text);
    } catch (error) {
      base64Result.textContent = error && error.message === "INPUT_TOO_LARGE"
        ? "⚠ Base64 text is too large. Maximum supported decoded UTF-8 payload is 1 MiB."
        : "❌ Invalid Base64 or malformed UTF-8 text.";
      lastBase64Result = "";
      return;
    }
  }

  lastBase64Result = decoded;
  base64Result.innerHTML = `🔓 Base64 Decoded<br><br>${codeBlock(decoded)}`;
}

function clearBase64Result() {
  base64Input.value = "";
  base64Result.textContent = "Waiting for Base64 input...";
  lastBase64Result = "";
  lastBase64Envelope = null;
}
// ===== Email Format Checker =====
function inspectEmailAddress(email) {
  if (email.length > 254) return { valid: false, reason: "The address exceeds the 254-character email limit." };

  const atIndex = email.indexOf("@");
  if (atIndex <= 0 || atIndex !== email.lastIndexOf("@") || atIndex === email.length - 1) {
    return { valid: false, reason: "Use one @ symbol with a local part and a domain." };
  }

  const localPart = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);

  if (localPart.length > 64) return { valid: false, reason: "The local part exceeds 64 characters." };
  if (
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..") ||
    !/^[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~.-]+$/.test(localPart)
  ) {
    return { valid: false, reason: "The local part contains unsupported characters or dot placement." };
  }

  if (!/^[\p{L}\p{N}.-]+$/u.test(domain) || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) {
    return { valid: false, reason: "The domain contains invalid characters or dot placement." };
  }

  let asciiDomain;
  try {
    const parsedDomain = new URL(`http://${domain}/`);
    if (parsedDomain.username || parsedDomain.password || parsedDomain.port || parsedDomain.pathname !== "/") {
      return { valid: false, reason: "The domain contains unsupported URL components." };
    }
    asciiDomain = parsedDomain.hostname.toLowerCase();
  } catch {
    return { valid: false, reason: "The domain is not a valid hostname." };
  }

  if (!asciiDomain || asciiDomain.length > 253) {
    return { valid: false, reason: "The domain length is invalid." };
  }

  const labels = asciiDomain.split(".");
  if (
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(asciiDomain) ||
    labels.length < 2 ||
    labels.some(label =>
      label.length < 1 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
    )
  ) {
    return { valid: false, reason: "The domain must contain valid DNS labels, not an IP address literal." };
  }

  if (labels[labels.length - 1].length < 2 || !/[a-z]/i.test(labels[labels.length - 1])) {
    return { valid: false, reason: "The top-level domain must contain at least two characters." };
  }

  if (localPart.length + 1 + asciiDomain.length > 254) {
    return { valid: false, reason: "The normalized address exceeds the 254-character email limit." };
  }

  return { valid: true, reason: "The address matches the supported email syntax." };
}

function validateEmail() {
  const rawEmail = emailInput.value;
  const contracts = window.AbudiToolContracts;
  let email;
  let result;

  if (contracts) {
    const outcome = contracts.capture("email-validator", () => {
      const validatedEmail = contracts.validateString(rawEmail, {
        tool: "email-validator",
        required: true,
        requiredCode: "INPUT_REQUIRED",
        trim: true
      });
      const inspection = inspectEmailAddress(validatedEmail);
      return contracts.validateOutput(
        {
          valid: inspection.valid,
          reason: inspection.reason
        },
        value => value !== null &&
          typeof value === "object" &&
          typeof value.valid === "boolean" &&
          typeof value.reason === "string",
        { tool: "email-validator" }
      );
    }, "EMAIL_VALIDATION_FAILED");

    lastEmailEnvelope = outcome;
    if (outcome.status === "failure") {
      lastEmailResult = "";
      emailResult.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter an email address first."
        : "❌ Email validation failed. Please review the input and try again.";
      return;
    }

    email = rawEmail.trim();
    result = outcome.data;
  } else {
    // Compatibility path for isolated legacy callers without the contract module.
    lastEmailEnvelope = null;
    email = rawEmail.trim();
    if (!email) {
      emailResult.textContent = "⚠ Please enter an email address first.";
      lastEmailResult = "";
      return;
    }
    result = inspectEmailAddress(email);
  }

  const status = result.valid ? "Format appears valid" : "Invalid email format";
  const icon = result.valid ? "✅" : "❌";
  lastEmailResult = `${email} - ${status}\n${result.reason}\nThis check does not verify mailbox existence or deliverability.`;
  emailResult.innerHTML = `📧 Email Format Check<br><br><b>Email:</b> ${sanitize(email)}<br><br>${icon} <b>${status}</b><br>${sanitize(result.reason)}<br><br><small>This is a syntax check only. It does not verify that the mailbox exists, accepts mail, or is reachable.</small>`;
}

function clearEmailResult() {
  emailInput.value = "";
  emailResult.textContent = "Waiting for email input...";
  lastEmailResult = "";
  lastEmailEnvelope = null;
}
// ===== URL Parser Pro =====
function inspectUrlAddress(input) {
  if (/[\x00-\x1F\x7F]/.test(input)) throw new Error("INVALID_URL_CONTROL_CHARACTERS");
  if (!input) throw new Error("INPUT_REQUIRED");

  const hasHttpScheme = /^https?:\/\//i.test(input);
  const looksLikeHostPort = /^(?:localhost|[^:/?#.]+(?:\.[^:/?#.]+)+|\[[0-9a-f:.]+\]):\d+(?:[/?#]|$)/i.test(input);
  const hasExplicitScheme = /^[a-z][a-z\d+.-]*:/i.test(input);
  if (hasExplicitScheme && !hasHttpScheme && !looksLikeHostPort) {
    throw new Error("UNSUPPORTED_URL_SCHEME");
  }

  let url;
  try {
    url = new URL(hasHttpScheme ? input : "https://" + input);
  } catch {
    throw new Error("INVALID_URL");
  }
  if (!["http:", "https:"].includes(url.protocol) || !url.hostname) {
    throw new Error("UNSUPPORTED_URL_SCHEME");
  }

  const hasCredentials = Boolean(url.username || url.password);
  const safeUrl = new URL(url.href);
  safeUrl.username = "";
  safeUrl.password = "";

  const safeQuery = redactLinkUrlParameters(url.search);
  const safeFragment = redactLinkUrlParameters(url.hash);
  const query = url.search ? safeQuery.value : "None";
  const fragment = url.hash ? safeFragment.value : "None";
  const hasSensitiveParameters = safeQuery.redacted || safeFragment.redacted;
  safeUrl.search = url.search ? safeQuery.value : "";
  safeUrl.hash = url.hash ? safeFragment.value : "";

  const port = url.port || "Default";
  const sensitiveInputLabel = hasCredentials || hasSensitiveParameters
    ? "[URL contains sensitive data; redacted]"
    : input;
  const report = [
    "URL Analysis",
    "Original Input: " + sensitiveInputLabel,
    "Normalized URL: " + safeUrl.href,
    "Protocol: " + url.protocol,
    "Hostname: " + url.hostname,
    "Port: " + port,
    "Path: " + url.pathname,
    "Query: " + query,
    "Fragment: " + fragment,
    "Credentials: " + (hasCredentials ? "Present (redacted)" : "None")
  ].join("\n");

  return {
    sensitiveInputLabel,
    normalizedUrl: safeUrl.href,
    protocol: url.protocol,
    hostname: url.hostname,
    port,
    path: url.pathname,
    query,
    fragment,
    hasCredentials,
    report
  };
}

function isUrlParserOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    [
      "sensitiveInputLabel", "normalizedUrl", "protocol", "hostname",
      "port", "path", "query", "fragment", "report"
    ].every(key => typeof value[key] === "string") &&
    typeof value.hasCredentials === "boolean" &&
    (value.protocol === "http:" || value.protocol === "https:");
}

function renderUrlParserOutput(output) {
  lastUrlParserResult = output.report;
  urlParserResult.innerHTML = [
    "🌍 URL Analysis",
    "<b>Original Input:</b> " + sanitize(output.sensitiveInputLabel),
    "<b>Normalized URL:</b> " + sanitize(output.normalizedUrl),
    "<b>Protocol:</b> " + sanitize(output.protocol),
    "<b>Hostname:</b> " + sanitize(output.hostname),
    "<b>Port:</b> " + sanitize(output.port),
    "<b>Path:</b> " + sanitize(output.path),
    "<b>Query:</b> " + sanitize(output.query),
    "<b>Fragment:</b> " + sanitize(output.fragment),
    "<b>Credentials:</b> " + (output.hasCredentials ? "Present (redacted)" : "None")
  ].join("<br><br>");
}

function showUrlParserFailure(code) {
  lastUrlParserResult = "";
  if (code === "INPUT_REQUIRED") {
    urlParserResult.textContent = "⚠ Please enter a URL first.";
  } else if (code === "INVALID_URL_CONTROL_CHARACTERS") {
    urlParserResult.textContent = "❌ URL contains unsupported control characters.";
  } else if (code === "UNSUPPORTED_URL_SCHEME") {
    urlParserResult.textContent = "❌ Only HTTP and HTTPS URLs are supported.";
  } else {
    urlParserResult.textContent = "❌ Invalid URL. Check the hostname, port, and URL format.";
  }
}

function parseURL() {
  const rawInput = urlParserInput.value;
  const contracts = window.AbudiToolContracts;
  let output;

  if (contracts) {
    const outcome = contracts.capture("url-parser", () => {
      const input = contracts.validateString(rawInput, {
        tool: "url-parser",
        required: true,
        trim: true,
        requiredCode: "INPUT_REQUIRED"
      });
      return contracts.validateOutput(
        inspectUrlAddress(input),
        isUrlParserOutput,
        { tool: "url-parser" }
      );
    }, "URL_PARSE_FAILED");

    lastUrlParserEnvelope = outcome;
    if (outcome.status === "failure") {
      showUrlParserFailure(outcome.error.code);
      return;
    }
    output = outcome.data;
  } else {
    lastUrlParserEnvelope = null;
    try {
      output = inspectUrlAddress(rawInput.trim());
    } catch (error) {
      showUrlParserFailure(error && typeof error.message === "string"
        ? error.message
        : "URL_PARSE_FAILED");
      return;
    }
  }

  renderUrlParserOutput(output);
}

function clearUrlParserResult() {
  urlParserInput.value = "";
  urlParserResult.textContent = "Waiting for URL input...";
  lastUrlParserResult = "";
  lastUrlParserEnvelope = null;
}

// ===== URL Encoder / Decoder Pro =====

function showUrlCodecResult(mode, input, output) {
  lastUrlCodecResult = output;
  urlCodecResult.innerHTML = `🧩 URL ${mode}<br><br><b>Input:</b><br>${codeBlock(input)}<br><br><b>Result:</b><br>${codeBlock(output)}`;
}

function encodeUrlValue() {
  // encodeURIComponent treats whitespace as content; preserve it exactly.
  const input = urlCodecInput.value;
  const contracts = window.AbudiToolContracts;

  if (contracts) {
    const outcome = contracts.capture("url-codec", () => {
      const validatedInput = contracts.validateString(input, {
        tool: "url-codec",
        required: true,
        allowWhitespaceOnly: true,
        requiredCode: "INPUT_REQUIRED"
      });
      const data = {
        encoded: encodeURIComponent(validatedInput)
      };
      return contracts.validateOutput(
        data,
        value => value !== null &&
          typeof value === "object" &&
          typeof value.encoded === "string",
        { tool: "url-codec" }
      );
    }, "URL_CODEC_ENCODE_FAILED");

    lastUrlCodecEnvelope = outcome;
    if (outcome.status === "failure") {
      lastUrlCodecResult = "";
      urlCodecResult.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter text or URL to encode first."
        : "❌ Could not encode this value. Check for malformed Unicode input.";
      return;
    }

    showUrlCodecResult("Encoded", input, outcome.data.encoded);
    return;
  }

  // Compatibility path for isolated legacy callers without the shared registry.
  lastUrlCodecEnvelope = null;
  if (input.length === 0) {
    urlCodecResult.textContent = "⚠ Please enter text or URL to encode first.";
    lastUrlCodecResult = "";
    return;
  }
  try {
    showUrlCodecResult("Encoded", input, encodeURIComponent(input));
  } catch {
    urlCodecResult.textContent = "❌ Could not encode this value. Check for malformed Unicode input.";
    lastUrlCodecResult = "";
  }
}

function decodeUrlValue() {
  const input = urlCodecInput.value;
  const contracts = window.AbudiToolContracts;

  if (contracts) {
    const outcome = contracts.capture("url-codec", () => {
      const validatedInput = contracts.validateString(input, {
        tool: "url-codec",
        required: true,
        requiredCode: "INPUT_REQUIRED"
      });
      const data = {
        decoded: decodeURIComponent(validatedInput)
      };
      return contracts.validateOutput(
        data,
        value => value !== null &&
          typeof value === "object" &&
          typeof value.decoded === "string",
        { tool: "url-codec" }
      );
    }, "URL_CODEC_DECODE_FAILED");

    lastUrlCodecEnvelope = outcome;
    if (outcome.status === "failure") {
      lastUrlCodecResult = "";
      urlCodecResult.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter encoded URL text to decode first."
        : "❌ Invalid percent-encoded URL text.";
      return;
    }

    showUrlCodecResult("Decoded", input, outcome.data.decoded);
    return;
  }

  // Preserve the legacy empty-input rule: whitespace-only encoded input is empty.
  lastUrlCodecEnvelope = null;
  if (!input.trim()) {
    urlCodecResult.textContent = "⚠ Please enter encoded URL text to decode first.";
    lastUrlCodecResult = "";
    return;
  }
  try {
    showUrlCodecResult("Decoded", input, decodeURIComponent(input));
  } catch {
    urlCodecResult.textContent = "❌ Invalid percent-encoded URL text.";
    lastUrlCodecResult = "";
  }
}

function clearUrlCodecResult() {
  urlCodecInput.value = "";
  urlCodecResult.textContent = "Waiting for URL encode/decode input...";
  lastUrlCodecResult = "";
  lastUrlCodecEnvelope = null;
}
// ===== IP Analyzer Pro =====
function isValidIPv4(ip) {
  if (typeof ip !== "string") return false;
  const parts = ip.split(".");
  return parts.length === 4 && parts.every(part =>
    /^\d+$/.test(part) &&
    !(part.length > 1 && part.startsWith("0")) &&
    Number(part) >= 0 &&
    Number(part) <= 255
  );
}

function parseIPv6(ip) {
  if (typeof ip !== "string" || !ip || ip.includes("%") || ip.includes(":::")) {
    return null;
  }

  let value = ip;

  // IPv4-embedded IPv6 forms use the final 32 bits for a dotted-decimal address.
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon < 0) return null;

    const ipv4 = value.slice(lastColon + 1);
    if (!isValidIPv4(ipv4)) return null;

    const octets = ipv4.split(".").map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    value = value.slice(0, lastColon) + ":" + high + ":" + low;
  }

  const compressionIndex = value.indexOf("::");
  if (compressionIndex !== -1 && value.indexOf("::", compressionIndex + 2) !== -1) {
    return null;
  }

  let groups;
  if (compressionIndex === -1) {
    groups = value.split(":");
    if (groups.length !== 8) return null;
  } else {
    const leftText = value.slice(0, compressionIndex);
    const rightText = value.slice(compressionIndex + 2);
    const left = leftText ? leftText.split(":") : [];
    const right = rightText ? rightText.split(":") : [];

    if (left.some(group => !group) || right.some(group => !group)) return null;
    const missingGroups = 8 - left.length - right.length;
    if (missingGroups < 1) return null;
    groups = [...left, ...Array(missingGroups).fill("0"), ...right];
  }

  if (
    groups.length !== 8 ||
    groups.some(group => !/^[0-9a-fA-F]{1,4}$/.test(group))
  ) {
    return null;
  }

  return groups.map(group => Number.parseInt(group, 16));
}

function isValidIPv6(ip) {
  return parseIPv6(ip) !== null;
}

function classifyIPv4(ip) {
  const [a, b, c, d] = ip.split(".").map(Number);

  if (a === 255 && b === 255 && c === 255 && d === 255) {
    return { scope: "Limited broadcast", routable: "No", icon: "⚠", note: "Limited broadcast address; not a unicast destination." };
  }
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
    return { scope: "Private", routable: "No", icon: "✅", note: "Private-use address for internal networks." };
  }
  if (a === 127) {
    return { scope: "Loopback", routable: "No", icon: "⚠", note: "Points back to the same device." };
  }
  if (a === 169 && b === 254) {
    return { scope: "Link-local", routable: "No", icon: "⚠", note: "Link-local address used on the local network segment." };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { scope: "Carrier-grade NAT", routable: "Limited", icon: "⚠", note: "Shared address space commonly used by service providers." };
  }
  if (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) {
    return { scope: "Documentation", routable: "No", icon: "⚠", note: "Reserved for examples and documentation." };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { scope: "Benchmarking", routable: "No", icon: "⚠", note: "Reserved for network benchmarking tests." };
  }

  // IANA-registered service prefixes with global reachability are identified
  // explicitly instead of being presented as generic public host addresses.
  if (a === 192 && b === 31 && c === 196) {
    return { scope: "AS112-v4 service", routable: "Yes", icon: "⚠", note: "IANA-registered AS112-v4 service prefix; listed as globally reachable in the special-purpose registry." };
  }
  if (a === 192 && b === 52 && c === 193) {
    return { scope: "AMT service", routable: "Yes", icon: "⚠", note: "IANA-registered Automatic Multicast Tunneling service prefix; listed as globally reachable in the special-purpose registry." };
  }
  if (a === 192 && b === 175 && c === 48) {
    return { scope: "Direct Delegation AS112 service", routable: "Yes", icon: "⚠", note: "IANA-registered direct-delegation AS112 service prefix; listed as globally reachable in the special-purpose registry." };
  }

  // More-specific IANA assignments take precedence over the 192.0.0.0/24 parent block.
  if (a === 192 && b === 0 && c === 0) {
    if (d === 9) {
      return { scope: "PCP anycast", routable: "Yes", icon: "⚠", note: "IANA-assigned Port Control Protocol anycast address." };
    }
    if (d === 10) {
      return { scope: "TURN anycast", routable: "Yes", icon: "⚠", note: "IANA-assigned Traversal Using Relays around NAT anycast address." };
    }
    if (d <= 7) {
      return { scope: "IPv4 service continuity", routable: "Limited", icon: "⚠", note: "Special-purpose service-continuity prefix; not globally reachable." };
    }
    if (d === 8) {
      return { scope: "Dummy address", routable: "No", icon: "⚠", note: "Special-purpose dummy address; not a general destination." };
    }
    if (d === 170 || d === 171) {
      return { scope: "NAT64/DNS64 discovery", routable: "No", icon: "⚠", note: "Reserved for NAT64/DNS64 discovery mechanisms." };
    }
    return { scope: "Unassigned protocol block", routable: "No", icon: "⚠", note: "Part of the IETF protocol-assignment block; usable only where a more-specific assignment exists." };
  }

  // 192.88.99.2/32 is a more-specific assignment within the deprecated 6to4 block.
  if (a === 192 && b === 88 && c === 99) {
    if (d === 2) {
      return { scope: "6a44 relay anycast", routable: "Limited", icon: "⚠", note: "IANA-assigned 6a44 relay anycast address; not globally reachable." };
    }
    return { scope: "Deprecated 6to4 relay", routable: "No", icon: "⚠", note: "Deprecated 6to4 relay anycast block." };
  }

  if (a >= 224 && a <= 239) {
    return { scope: "Multicast", routable: "Special", icon: "⚠", note: "Used for multicast traffic, not ordinary unicast hosts." };
  }
  if (a === 0 || a >= 240) {
    return { scope: "Reserved", routable: "No", icon: "⚠", note: "Reserved or special-use IPv4 address space." };
  }
  return { scope: "Public", routable: "Yes", icon: "✅", note: "Globally reachable unicast range; this classification is not a reputation or safety check." };
}

function classifyIPv6(ip) {
  const groups = parseIPv6(ip);
  if (!groups) {
    return { scope: "Invalid", routable: "No", icon: "⚠", note: "The IPv6 address is invalid." };
  }

  const allZeroPrefix = groups.slice(0, 7).every(group => group === 0);
  const first = groups[0];
  const second = groups[1];
  if (allZeroPrefix && groups[7] === 1) {
    return { scope: "Loopback", routable: "No", icon: "⚠", note: "Points back to the same device." };
  }
  if (groups.every(group => group === 0)) {
    return { scope: "Unspecified", routable: "No", icon: "⚠", note: "Represents no specific address." };
  }
  if (groups.slice(0, 5).every(group => group === 0) && groups[5] === 0xffff) {
    return { scope: "IPv4-mapped", routable: "Special", icon: "⚠", note: "Embeds an IPv4 address; assess the embedded IPv4 address separately." };
  }

  // IANA IPv6 special-purpose assignments; specific allocations precede parent blocks.
  if (first === 0x0064 && second === 0xff9b && groups.slice(2, 6).every(group => group === 0)) {
    return { scope: "IPv4-translatable", routable: "Yes", icon: "⚠", note: "IANA IPv4/IPv6 translation prefix; global reachability is permitted by its registry entry." };
  }
  if (first === 0x0064 && second === 0xff9b && groups[2] === 1) {
    return { scope: "IPv4-translatable", routable: "Limited", icon: "⚠", note: "Local-use IPv4/IPv6 translation prefix; not globally reachable." };
  }
  if (first === 0x0100 && second === 0 && groups[2] === 0 && groups[3] === 0) {
    return { scope: "Discard-only", routable: "No", icon: "⚠", note: "Reserved discard-only IPv6 address block." };
  }
  if (first === 0x0100 && second === 0 && groups[2] === 0 && groups[3] === 1) {
    return { scope: "Dummy prefix", routable: "No", icon: "⚠", note: "Special-purpose dummy IPv6 prefix." };
  }
  // TEREDO is registered for the entire 2001::/32 prefix.
  if (first === 0x2001 && second === 0) {
    return { scope: "Teredo", routable: "Special", icon: "⚠", note: "Teredo transition mechanism prefix; routing depends on the mechanism and network." };
  }
  if (first === 0x2001 && second === 1 && groups.slice(2, 7).every(group => group === 0) && [1, 2, 3].includes(groups[7])) {
    return { scope: "IETF anycast", routable: "Yes", icon: "⚠", note: "Specific IANA-registered protocol anycast address." };
  }
  if (first === 0x2001 && second === 2 && groups[2] === 0) {
    return { scope: "Benchmarking", routable: "Limited", icon: "⚠", note: "Reserved for IPv6 network benchmarking; not globally reachable." };
  }
  if (first === 0x2001 && second === 3) {
    return { scope: "AMT", routable: "Yes", icon: "⚠", note: "IANA-registered Automatic Multicast Tunneling prefix." };
  }
  if (first === 0x2001 && second === 4 && groups[2] === 0x0112) {
    return { scope: "AS112 service", routable: "Yes", icon: "⚠", note: "IANA-registered AS112 service prefix." };
  }
  if (first === 0x2001 && (second & 0xfff0) === 0x0010) {
    return { scope: "Deprecated ORCHID", routable: "No", icon: "⚠", note: "Deprecated ORCHID prefix." };
  }
  if (first === 0x2001 && (second & 0xfff0) === 0x0020) {
    return { scope: "ORCHIDv2", routable: "Yes", icon: "⚠", note: "IANA-registered ORCHIDv2 special-purpose prefix." };
  }
  if (first === 0x2001 && (second & 0xfff0) === 0x0030) {
    return { scope: "Drone Remote ID", routable: "Yes", icon: "⚠", note: "IANA-registered Drone Remote ID protocol prefix." };
  }
  if (first === 0x2001 && second <= 0x01ff) {
    return { scope: "Unassigned IETF protocol block", routable: "No", icon: "⚠", note: "Within the IETF protocol-assignment block; use only where a more-specific IANA allocation exists." };
  }
  if (first === 0x2001 && second === 0x0db8) {
    return { scope: "Documentation", routable: "No", icon: "⚠", note: "Reserved for examples and documentation." };
  }
  if (first === 0x3fff && (second & 0xf000) === 0) {
    return { scope: "Documentation", routable: "No", icon: "⚠", note: "Reserved for documentation and examples." };
  }
  if (first === 0x2002) {
    return { scope: "6to4", routable: "Special", icon: "⚠", note: "Deprecated transition mechanism; do not interpret as a normal public endpoint." };
  }
  if (first === 0x2620 && second === 0x004f && groups[2] === 0x8000) {
    return { scope: "Direct Delegation AS112 service", routable: "Yes", icon: "⚠", note: "IANA-registered IPv6 direct-delegation AS112 service prefix; listed as globally reachable in the special-purpose registry." };
  }
  if (first === 0x5f00) {
    return { scope: "Segment-routing SID", routable: "Limited", icon: "⚠", note: "Reserved for Segment Routing over IPv6 identifiers; not globally reachable." };
  }
  if ((first & 0xffc0) === 0xfe80) {
    return { scope: "Link-local", routable: "No", icon: "⚠", note: "Link-local address used on the local network segment." };
  }
  if ((first & 0xfe00) === 0xfc00) {
    return { scope: "Unique local", routable: "No", icon: "✅", note: "Private-style IPv6 address for local networks." };
  }
  if ((first & 0xff00) === 0xff00) {
    return { scope: "Multicast", routable: "Special", icon: "⚠", note: "Used for multicast traffic, not ordinary unicast hosts." };
  }
  if ((first & 0xe000) === 0x2000) {
    return { scope: "Global/Public", routable: "Yes", icon: "✅", note: "IPv6 global unicast range; this classification is not a reputation or safety check." };
  }
  return { scope: "Reserved / Special", routable: "No", icon: "⚠", note: "This address is outside the global unicast range." };
}
function inspectIpAddress(ip) {
  const isIPv4 = isValidIPv4(ip);
  const isIPv6 = isValidIPv6(ip);
  if (!isIPv4 && !isIPv6) {
    throw new Error("INVALID_IP_ADDRESS");
  }

  const version = isIPv4 ? "IPv4" : "IPv6";
  const info = isIPv4 ? classifyIPv4(ip) : classifyIPv6(ip);
  return {
    input: ip,
    version,
    scope: info.scope,
    routable: info.routable,
    icon: info.icon,
    note: info.note,
    mapSupport: info.routable === "Yes" ? "Future v2 candidate" : "No"
  };
}

function isIpAnalysisOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    typeof value.input === "string" &&
    (value.version === "IPv4" || value.version === "IPv6") &&
    typeof value.scope === "string" &&
    value.scope.length > 0 &&
    ["Yes", "No", "Limited", "Special"].includes(value.routable) &&
    typeof value.icon === "string" &&
    typeof value.note === "string" &&
    typeof value.mapSupport === "string";
}

function renderIpAnalysis(analysis) {
  const isLocal = analysis.scope === "Private" ||
    analysis.scope === "Unique local";
  lastIpAnalysisResult = [
    "IP Analysis",
    "Input: " + analysis.input,
    "Version: " + analysis.version,
    "Scope: " + analysis.scope,
    "Internet Routable: " + analysis.routable,
    "Map Support: " + analysis.mapSupport,
    "Note: " + analysis.note
  ].join("\n");

  ipAnalyzerResult.innerHTML = [
    "🌐 IP Analysis",
    "<b>Input:</b> " + sanitize(analysis.input),
    "<b>Version:</b> " + analysis.version,
    "<b>Scope:</b> " + analysis.icon + " " + sanitize(analysis.scope),
    "<b>Internet Routable:</b> " + sanitize(analysis.routable),
    "<b>Map Support:</b> " + sanitize(analysis.mapSupport),
    "<br><b>Checks:</b>",
    "✅ Valid " + analysis.version,
    (analysis.routable === "Yes" ? "✅" : "⚠") + " Public internet routing",
    (isLocal ? "✅" : "⚠") + " Local/private detection",
    "<br><b>Advice:</b> " + sanitize(analysis.note),
    "<br><small>🗺️ GeoIP maps are planned for a future version and should be approximate only.</small>"
  ].join("<br>");
}

function analyzeIp() {
  const rawInput = ipInput.value;
  const contracts = window.AbudiToolContracts;
  let analysis;

  if (contracts) {
    const outcome = contracts.capture("ip-analyzer", () => {
      const ip = contracts.validateString(rawInput, {
        tool: "ip-analyzer",
        required: true,
        requiredCode: "INPUT_REQUIRED",
        trim: true,
        trimForValidation: true
      });
      // A textual IPv6 address with an embedded IPv4 tail is at most 45
      // characters; reject oversized input after trimming, preserving legacy
      // acceptance of surrounding whitespace.
      if (Array.from(ip).length > 45) {
        throw contracts.createError("INVALID_IP_ADDRESS", {
          tool: "ip-analyzer"
        });
      }
      const data = inspectIpAddress(ip);
      return contracts.validateOutput(data, isIpAnalysisOutput, {
        tool: "ip-analyzer"
      });
    }, "IP_ANALYSIS_FAILED");

    lastIpAnalysisEnvelope = outcome;
    if (outcome.status === "failure") {
      lastIpAnalysisResult = "";
      ipAnalyzerResult.textContent = outcome.error.code === "INPUT_REQUIRED"
        ? "⚠ Please enter an IPv4 or IPv6 address first."
        : "❌ Invalid IP address.";
      return;
    }

    analysis = outcome.data;
  } else {
    // Compatibility path for isolated legacy callers without the registry.
    lastIpAnalysisEnvelope = null;
    const ip = rawInput.trim();
    if (!ip) {
      ipAnalyzerResult.textContent = "⚠ Please enter an IPv4 or IPv6 address first.";
      lastIpAnalysisResult = "";
      return;
    }
    if (Array.from(ip).length > 45) {
      ipAnalyzerResult.textContent = "❌ Invalid IP address.";
      lastIpAnalysisResult = "";
      return;
    }
    try {
      analysis = inspectIpAddress(ip);
    } catch {
      ipAnalyzerResult.textContent = "❌ Invalid IP address.";
      lastIpAnalysisResult = "";
      return;
    }
  }

  renderIpAnalysis(analysis);
}

function clearIpAnalysisResult() {
  ipInput.value = "";
  ipAnalyzerResult.textContent = "Waiting for IP input...";
  lastIpAnalysisResult = "";
  lastIpAnalysisEnvelope = null;
}

// ===== File Hash Checker Pro =====
const FILE_HASH_MAX_BYTES = 100 * 1024 * 1024;
const RISKY_FILE_EXTENSIONS = new Set(["exe", "msi", "apk", "bat", "cmd", "sh", "ps1", "vbs", "js", "jar", "scr", "com", "dll", "deb", "rpm", "dmg", "pkg", "app", "run"]);
let fileHashRequestId = 0;

function getFileExtension(fileName) {
  const name = String(fileName || "").toLowerCase();
  const dotIndex = name.lastIndexOf(".");
  if (dotIndex <= 0 || dotIndex === name.length - 1) return "";
  return name.slice(dotIndex + 1);
}

function getFileSecurityNote(file) {
  const extension = getFileExtension(file.name);
  if (RISKY_FILE_EXTENSIONS.has(extension)) {
    return {
      icon: "⚠️",
      title: "Potentially risky file type",
      message: "This file type can be dangerous if opened. Abudi only generates its hash and does not execute it."
    };
  }
  return {
    icon: "🛡️",
    title: "Local-only hash analysis",
    message: "This file is processed inside your browser. It is not uploaded and not executed."
  };
}

function sanitizeReportField(value) {
  return String(value == null ? "" : value)
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 255);
}

function sanitizeDownloadFileName(fileName) {
  const safeName = String(fileName || "")
    .replace(/[<>:"/\\|?*\u0000-\u001F]/g, "_")
    .replace(/^[. ]+/, "")
    .replace(/[. ]+$/g, "")
    .trim()
    .slice(0, 120);
  return safeName || "file";
}

function invalidateFileHashRequest() {
  fileHashRequestId += 1;
  lastFileHash = "";
  lastFileName = "";
  lastFileReport = "";
  lastFileHashEnvelope = null;
}

function handleFileHashSelectionChange() {
  invalidateFileHashRequest();
  fileHashResult.innerHTML = fileHashInput.files && fileHashInput.files.length
    ? "File selection changed. Generate a new hash to continue."
    : "Waiting for file input...";
}

function createFileHashError(code, contracts, category) {
  return contracts
    ? contracts.createError(code, { tool: "file-hash-checker", category })
    : new Error(code);
}

function isFileHashOutput(value) {
  return value !== null &&
    typeof value === "object" &&
    value.algorithm === "SHA-256" &&
    typeof value.digest === "string" &&
    /^[a-f0-9]{64}$/.test(value.digest) &&
    typeof value.fileName === "string" &&
    typeof value.fileType === "string" &&
    Number.isSafeInteger(value.fileSize) &&
    value.fileSize >= 0 &&
    value.fileSize <= FILE_HASH_MAX_BYTES &&
    typeof value.lastModified === "string" &&
    value.securityNote !== null &&
    typeof value.securityNote === "object" &&
    typeof value.securityNote.icon === "string" &&
    typeof value.securityNote.title === "string" &&
    typeof value.securityNote.message === "string";
}

async function computeFileHashOutput(file, contracts) {
  if (!file) {
    throw createFileHashError("FILE_INPUT_REQUIRED", contracts, "validation");
  }
  if (!Number.isSafeInteger(file.size) || file.size < 0) {
    throw createFileHashError("FILE_SIZE_INVALID", contracts, "validation");
  }
  if (file.size > FILE_HASH_MAX_BYTES) {
    throw createFileHashError("FILE_TOO_LARGE", contracts, "validation");
  }

  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || !cryptoApi.subtle || typeof cryptoApi.subtle.digest !== "function") {
    throw createFileHashError("CRYPTO_UNAVAILABLE", contracts, "unavailable");
  }
  if (typeof file.arrayBuffer !== "function") {
    throw createFileHashError("FILE_READ_UNAVAILABLE", contracts, "unavailable");
  }

  const buffer = await file.arrayBuffer();
  if (
    !buffer ||
    Object.prototype.toString.call(buffer) !== "[object ArrayBuffer]" ||
    !Number.isSafeInteger(buffer.byteLength)
  ) {
    throw createFileHashError("FILE_READ_INVALID", contracts, "operation");
  }
  if (buffer.byteLength !== file.size) {
    throw createFileHashError("FILE_SIZE_MISMATCH", contracts, "validation");
  }
  if (buffer.byteLength > FILE_HASH_MAX_BYTES) {
    throw createFileHashError("FILE_TOO_LARGE", contracts, "validation");
  }

  const hashBuffer = await cryptoApi.subtle.digest("SHA-256", buffer);
  const hashBytes = new Uint8Array(hashBuffer);
  if (hashBytes.byteLength !== 32) {
    throw createFileHashError("OUTPUT_HASH_LENGTH_INVALID", contracts, "contract");
  }

  const hashHex = Array.from(hashBytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
  const safeFileName = sanitizeReportField(file.name);
  const fileType = sanitizeReportField(file.type || "Unknown") || "Unknown";
  const lastModified = Number.isFinite(file.lastModified)
    ? sanitizeReportField(formatDate(file.lastModified))
    : "Unknown";
  const securityNote = getFileSecurityNote(file);

  const output = {
    algorithm: "SHA-256",
    digest: hashHex,
    fileName: safeFileName,
    fileType,
    fileSize: file.size,
    lastModified,
    securityNote: {
      icon: securityNote.icon,
      title: sanitizeReportField(securityNote.title),
      message: sanitizeReportField(securityNote.message)
    }
  };

  return contracts
    ? contracts.validateOutput(output, isFileHashOutput, { tool: "file-hash-checker" })
    : output;
}

function renderFileHashOutput(output) {
  lastFileHash = output.digest;
  lastFileName = output.fileName;
  const fileSizeFormatted = formatFileSize(output.fileSize);
  const generatedAt = new Date().toLocaleString();

  lastFileReport = [
    "File Hash Report",
    "Generated: " + generatedAt,
    "Algorithm: " + output.algorithm,
    "File Name: " + output.fileName,
    "File Type: " + output.fileType,
    "File Size: " + fileSizeFormatted + " (" + output.fileSize + " bytes)",
    "Last Modified: " + output.lastModified,
    "SHA-256: " + output.digest,
    "",
    "Security Notes:",
    "- The file was processed locally in the browser.",
    "- The file was not uploaded.",
    "- The file was not executed.",
    "- This tool generates a hash only; it does not claim the file is virus-free.",
    "- Security warning: " + output.securityNote.title + " - " + output.securityNote.message
  ].join("\n");

  fileHashResult.innerHTML =
    "📂 File Hash<br><br><b>File Name:</b> " + sanitize(output.fileName) +
    "<br><b>File Type:</b> " + sanitize(output.fileType) +
    "<br><b>File Size:</b> " + sanitize(fileSizeFormatted) +
    " (" + output.fileSize + " bytes)" +
    "<br><b>Last Modified:</b> " + sanitize(output.lastModified) +
    "<br><br>" + sanitize(output.securityNote.icon) +
    " <b>" + sanitize(output.securityNote.title) + ":</b> " +
    sanitize(output.securityNote.message) +
    "<br><br>🛡️ <b>Privacy:</b> Local-only. The file is not uploaded and not executed." +
    "<br>⚠️ <b>Important:</b> Hash generated successfully, but this is not an antivirus scan and does not prove the file is safe." +
    "<br><br><b>SHA-256:</b><br><br>" + codeBlock(output.digest);
}

function showFileHashFailure(code, file) {
  const actualSize = file && Number.isFinite(file.size) && file.size >= 0
    ? formatFileSize(file.size)
    : "Unknown";
  lastFileHash = "";
  lastFileName = "";
  lastFileReport = "";

  if (code === "FILE_INPUT_REQUIRED") {
    fileHashResult.textContent = "⚠ Please choose a file first.";
  } else if (code === "FILE_TOO_LARGE" || code === "FILE_SIZE_INVALID") {
    fileHashResult.textContent =
      "⚠ File is too large or has an invalid size.\n\nMaximum supported size: " +
      formatFileSize(FILE_HASH_MAX_BYTES) + "\nYour file size: " + actualSize +
      "\n\nThe limit helps reduce memory pressure and browser instability.";
  } else if (code === "CRYPTO_UNAVAILABLE") {
    fileHashResult.textContent = "❌ SHA-256 is unavailable in this browser context. Open Abudi over HTTPS or use a browser that supports Web Crypto.";
  } else if (code === "FILE_READ_UNAVAILABLE" || code === "FILE_READ_INVALID" || code === "FILE_SIZE_MISMATCH") {
    fileHashResult.textContent = "❌ This browser could not read the selected file consistently. Try selecting the file again.";
  } else if (code === "OUTPUT_HASH_LENGTH_INVALID" || code === "OUTPUT_CONTRACT_INVALID") {
    fileHashResult.textContent = "❌ The cryptographic operation returned an invalid result. No hash was accepted.";
  } else {
    fileHashResult.textContent = "❌ Failed to generate file hash. The file could not be read or the browser's cryptographic operation failed.";
  }
}

async function generateFileHash() {
  const requestId = ++fileHashRequestId;
  const file = fileHashInput.files && fileHashInput.files[0];
  const contracts = window.AbudiToolContracts;

  lastFileHash = "";
  lastFileName = "";
  lastFileReport = "";
  lastFileHashEnvelope = null;
  fileHashResult.textContent = "⏳ Generating SHA-256 locally...";

  if (contracts) {
    const outcome = await contracts.captureAsync(
      "file-hash-checker",
      () => computeFileHashOutput(file, contracts),
      "FILE_HASH_FAILED"
    );

    if (requestId !== fileHashRequestId) return;

    lastFileHashEnvelope = outcome;
    if (outcome.status === "failure") {
      showFileHashFailure(outcome.error.code, file);
      return;
    }

    renderFileHashOutput(outcome.data);
    return;
  }

  // Compatibility path for isolated callers without the shared registry.
  try {
    const output = await computeFileHashOutput(file, null);
    if (requestId !== fileHashRequestId) return;
    renderFileHashOutput(output);
  } catch (error) {
    if (requestId !== fileHashRequestId) return;
    const code = error && typeof error.message === "string"
      ? error.message
      : "FILE_HASH_FAILED";
    showFileHashFailure(code, file);
  }
}

function downloadReport() {
  if (!lastFileReport || !lastFileName) {
    fileHashResult.innerHTML += "<br><br>⚠ No report to download. Generate a file hash first.";
    return;
  }

  let objectUrl = "";
  try {
    const blob = new Blob([lastFileReport], { type: "text/plain;charset=utf-8" });
    objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = `${sanitizeDownloadFileName(lastFileName)}_hash_report.txt`;
    anchor.hidden = true;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    // Delay revocation so browsers have time to begin the download.
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    fileHashResult.innerHTML += "<br><br>✅ Report download started.";
  } catch {
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    fileHashResult.innerHTML += "<br><br>❌ Report download failed in this browser.";
  }
}

function clearFileHashResult() {
  invalidateFileHashRequest();
  fileHashResult.innerHTML = "Waiting for file input...";
  fileHashInput.value = "";
}
// ===== Registry-backed Search / Categories =====
function initToolNavigation() {
  const searchInput = $("toolSearch");
  const clearSearchBtn = $("clearToolSearch");
  const noToolsFound = $("noToolsFound");
  const status = $("toolSearchStatus");
  const pillsContainer = $("toolCategoryPills");
  const registry = window.AbudiToolRegistry;

  if (!searchInput || !clearSearchBtn || !status || !pillsContainer ||
      !registry || typeof registry.searchTools !== "function") {
    throw new Error("TOOL_REGISTRY_NAVIGATION_NOT_READY");
  }

  pillsContainer.replaceChildren();
  const allPill = document.createElement("button");
  allPill.type = "button";
  allPill.className = "category-pill active";
  allPill.dataset.filter = "all";
  allPill.textContent = "All";
  pillsContainer.appendChild(allPill);

  for (const category of registry.listCategories()) {
    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = "category-pill";
    pill.dataset.filter = category.id;
    pill.textContent = category.label;
    pillsContainer.appendChild(pill);
  }

  let activeCategory = "all";
  const categoryTitles = Array.from(document.querySelectorAll(".category-title"));

  function setActiveCategory(category) {
    activeCategory = category;
    pillsContainer.querySelectorAll(".category-pill").forEach(item => {
      item.classList.toggle("active", item.dataset.filter === category);
    });
  }

  function updateVisibleTools() {
    const query = searchInput.value;
    const matched = registry.searchTools(query, activeCategory);
    const matchedIds = new Set(matched.map(tool => tool.id));
    const cards = Array.from(document.querySelectorAll(".tool-card"));
    let visibleCount = 0;

    cards.forEach(card => {
      const visible = matchedIds.has(card.dataset.toolId);
      card.classList.toggle("tool-hidden", !visible);
      if (visible) visibleCount += 1;
    });

    categoryTitles.forEach(title => {
      const category = title.dataset.categoryTitle;
      const hasVisibleCard = cards.some(card =>
        card.dataset.category === category && !card.classList.contains("tool-hidden")
      );
      title.classList.toggle("tool-hidden", !hasVisibleCard);
    });

    clearSearchBtn.hidden = !query.trim() && activeCategory === "all";
    if (noToolsFound) noToolsFound.classList.toggle("tool-hidden", visibleCount !== 0);
    const total = registry.listTools().length;
    status.textContent = visibleCount === total && activeCategory === "all" && !query.trim()
      ? "Showing all tools."
      : visibleCount === 0
        ? "No matching tools."
        : `Showing ${visibleCount} of ${total} tools.`;
  }

  searchInput.addEventListener("input", updateVisibleTools);
  clearSearchBtn.addEventListener("click", () => {
    searchInput.value = "";
    setActiveCategory("all");
    updateVisibleTools();
    searchInput.focus();
  });
  pillsContainer.addEventListener("click", event => {
    const pill = event.target.closest(".category-pill");
    if (!pill || !pillsContainer.contains(pill)) return;
    setActiveCategory(pill.dataset.filter);
    updateVisibleTools();
  });

  registry.validateDom(document);
  updateVisibleTools();
}
// ===== Event Listeners =====
bindClick("analyzeTextBtn", analyzeText);
bindClick("copyTextAnalysisBtn", () => copyLogicalValue(lastTextAnalysisResult, textAnalyzerResult, "Text analysis copied."));
bindClick("clearTextAnalysisBtn", clearTextAnalysisResult);
bindClick("checkPasswordBtn", checkPassword);
bindClick("copyPasswordCheckBtn", () => copyLogicalValue(lastPasswordCheckResult, passwordCheckerResult, "Password check result copied."));
bindClick("clearPasswordCheckBtn", clearPasswordCheckResult);
passwordInput.addEventListener("input", handlePasswordInputChange);
bindClick("generatePasswordBtn", generatePassword);
bindClick("copyPasswordBtn", () => copyLogicalValue(generatedPassword, passwordGeneratorResult, "Password copied."));
bindClick("clearPasswordBtn", clearPasswordResult);
bindClick("analyzeLinkBtn", analyzeLink);
bindClick("copyLinkAnalysisBtn", () => copyLogicalValue(lastLinkAnalysisResult, linkAnalyzerResult, "Link analysis copied."));
bindClick("clearLinkAnalysisBtn", clearLinkAnalysisResult);
bindClick("generateHashBtn", generateHash);
bindClick("copyHashBtn", () => copyLogicalValue(lastHashResult, hashResult, "Hash copied."));
bindClick("clearHashBtn", clearHashResult);
hashInput.addEventListener("input", handleHashInputChange);
hashType.addEventListener("change", handleHashAlgorithmChange);
bindClick("encodeBtn", encodeBase64);
bindClick("decodeBtn", decodeBase64);
bindClick("copyBase64Btn", () => copyLogicalValue(lastBase64Result, base64Result, "Base64 result copied."));
bindClick("clearBase64Btn", clearBase64Result);
bindClick("validateEmailBtn", validateEmail);
bindClick("copyEmailBtn", () => copyLogicalValue(lastEmailResult, emailResult, "Email result copied."));
bindClick("clearEmailBtn", clearEmailResult);
bindClick("parseUrlBtn", parseURL);
bindClick("copyUrlParserBtn", () => copyLogicalValue(lastUrlParserResult, urlParserResult, "URL analysis copied."));
bindClick("clearUrlParserBtn", clearUrlParserResult);
bindClick("urlEncodeBtn", encodeUrlValue);
bindClick("urlDecodeBtn", decodeUrlValue);
bindClick("copyUrlCodecBtn", () => copyLogicalValue(lastUrlCodecResult, urlCodecResult, "URL result copied."));
bindClick("clearUrlCodecBtn", clearUrlCodecResult);
bindClick("analyzeIpBtn", analyzeIp);
bindClick("copyIpAnalysisBtn", () => copyLogicalValue(lastIpAnalysisResult, ipAnalyzerResult, "IP analysis copied."));
bindClick("clearIpAnalysisBtn", clearIpAnalysisResult);
bindClick("generateFileHashBtn", generateFileHash);
bindClick("copyFileHashBtn", () => copyLogicalValue(lastFileHash, fileHashResult, "SHA-256 copied."));
bindClick("downloadReportBtn", downloadReport);
bindClick("clearFileHashBtn", clearFileHashResult);
fileHashInput.addEventListener("change", handleFileHashSelectionChange);

initToolNavigation();
