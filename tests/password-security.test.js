const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const script = fs.readFileSync(path.join(root, "script.js"), "utf8");
const shell = fs.readFileSync(path.join(root, "shell-text-password-1-8-3.js"), "utf8");
const registrySource = fs.readFileSync(path.join(root, "tool-registry-v1-0.js"), "utf8");
const hostGrantsSource = fs.readFileSync(path.join(root, "tool-host-grants-v1-0.js"), "utf8");
const hostStartupSource = fs.readFileSync(path.join(root, "tool-host-startup-v1-0.js"), "utf8");
const capabilityPolicySource = fs.readFileSync(path.join(root, "tool-capability-policy-v1-0.js"), "utf8");
const contractsSource = fs.readFileSync(path.join(root, "tool-contracts-v1-9.js"), "utf8");

assert.match(html, /<input type="password" id="passwordInput"/);
assert.match(shell, /<input type="password" id="passwordInput"/);
const generatorSource = script.slice(script.indexOf("function generatePassword()"), script.indexOf("\nfunction clearPasswordResult()"));
assert.doesNotMatch(generatorSource, /Math\.random/);
assert.match(script, /function secureRandomIndex\(max\)/);
assert.match(script, /getRandomValues/);

const dom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });
const { window } = dom;
for (const id of ["passwordLength", "passwordGeneratorResult", "passwordInput", "passwordCheckerResult", "generatePasswordBtn", "checkPasswordBtn"]) {
  assert.ok(window.document.getElementById(id), "Missing DOM element: " + id);
}
let randomCalls = 0;
window.crypto.getRandomValues = array => {
  randomCalls++;
  array[0] = (randomCalls * 37) % 256;
  return array;
};
window.Math.random = () => { throw new Error("Math.random must not be used for password generation"); };
window.eval(capabilityPolicySource);
window.eval(registrySource);
  window.eval(hostGrantsSource);
  window.eval(hostStartupSource);
window.eval(contractsSource);
window.eval(
  script +
  "\nwindow.__passwordStates = () => ({ check: lastPasswordCheckEnvelope, generator: lastPasswordGeneratorEnvelope, generatedPassword });"
);
window.document.getElementById("passwordLength").value = "24";
window.document.getElementById("generatePasswordBtn").click();
const resultElement = window.document.getElementById("passwordGeneratorResult");
const result = resultElement.textContent;
assert.match(result, /Length: 24 characters/);
const password = result.split("Password:")[1].trim();
assert.equal(password.length, 24);
const passwordOutput = resultElement.querySelector("code.generated-password");
assert.ok(passwordOutput, "Generated password should use a dedicated styled code element");
assert.equal(passwordOutput.textContent, password, "Password must be inserted as text, not parsed as HTML");
assert.match(password, /[a-z]/);
assert.match(password, /[A-Z]/);
assert.match(password, /\d/);
assert.match(password, /[!@#$%^&*()_+\-=\[\]{}|;:,.<>/?]/);
assert.ok(randomCalls > 0, "Web Crypto must be used");
assert.equal(window.__passwordStates().generator.status, "success");
assert.equal(window.__passwordStates().generator.tool, "password-generator");
assert.equal(window.__passwordStates().generator.data.length, 24);
assert.equal(
  Object.prototype.hasOwnProperty.call(window.__passwordStates().generator.data, "password"),
  false,
  "Generated password must not be stored in the shared envelope."
);

window.document.getElementById("passwordInput").value = "ExampleSecret123!";
window.document.getElementById("checkPasswordBtn").click();
const checkResult = window.document.getElementById("passwordCheckerResult").textContent;
assert.match(checkResult, /15\+ characters \(length indicator only\)/);
assert.doesNotMatch(checkResult, /Strong Password/);
assert.match(checkResult, /no breached-password database lookup/i);
assert.doesNotMatch(checkResult, /ExampleSecret123!/, "Password checker output must not reveal the entered password");
assert.equal(window.__passwordStates().check.status, "success");
assert.equal(window.__passwordStates().check.tool, "password-checker");
assert.equal(window.__passwordStates().check.data.length, 17);
assert.equal(JSON.stringify(window.__passwordStates().check).includes("ExampleSecret123!"), false);


const passwordField = window.document.getElementById("passwordInput");
const checkButton = window.document.getElementById("checkPasswordBtn");
passwordField.value = "Password123!";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Predictable pattern detected/);
assert.doesNotMatch(window.document.getElementById("passwordCheckerResult").textContent, /Password123!/);

passwordField.value = "aaaaaaaaaaaaaaaa";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Predictable pattern detected/);

passwordField.value = "UniquePassWord";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Below 15-character single-factor benchmark/);

passwordField.value = "UniquePassWord!";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /15\+ characters \(length indicator only\)/);

passwordField.value = "🛡".repeat(15);
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /15 Unicode characters/);

passwordField.value = "abcdefghijklmno";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /15\+ characters \(length indicator only\)/);
assert.doesNotMatch(window.document.getElementById("passwordCheckerResult").textContent, /Strong Password/);

passwordField.value = "LongUniquePassphraseExample";
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Password Quality Check/);
passwordField.value = "changed";
passwordField.dispatchEvent(new window.Event("input"));
assert.equal(window.__passwordStates().check, null);
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Password changed/);

passwordField.value = "x".repeat(5000);
checkButton.click();
assert.match(window.document.getElementById("passwordCheckerResult").textContent, /Maximum supported length/);
assert.equal(window.__passwordStates().check.status, "failure");
assert.equal(window.__passwordStates().check.error.code, "PASSWORD_TOO_LONG");

dom.window.close();
console.log("Password security regression test: PASS");

// Rejection sampling must discard out-of-range bytes rather than introduce modulo bias.
let samples = [255, 7];
window.crypto.getRandomValues = array => {
  const sample = samples.shift();
  array[0] = sample;
  return array;
};
assert.equal(window.secureRandomIndex(10), 7, "Out-of-range random bytes must be rejected");

// If Web Crypto fails, generation must fail closed and expose no generated password.
const failureDom = new JSDOM(html, { runScripts: "outside-only", url: "https://example.test/" });
const failureWindow = failureDom.window;
failureWindow.crypto.getRandomValues = () => { throw new Error("CRYPTO_UNAVAILABLE"); };
failureWindow.eval(capabilityPolicySource);
failureWindow.eval(registrySource);
failureWindow.eval(hostGrantsSource);
failureWindow.eval(hostStartupSource);
failureWindow.eval(script);
failureWindow.document.getElementById("generatePasswordBtn").click();
const failureResult = failureWindow.document.getElementById("passwordGeneratorResult").textContent;
assert.match(failureResult, /Secure password generation is unavailable/);
assert.equal(failureResult.includes("Password:"), false, "Failed generation must not render a password label or value");
failureWindow.document.getElementById("copyPasswordBtn").click();
assert.match(
  failureWindow.document.getElementById("passwordGeneratorResult").textContent,
  /Nothing to copy yet/,
  "Failed generation must clear the internal password state"
);
failureDom.window.close();
