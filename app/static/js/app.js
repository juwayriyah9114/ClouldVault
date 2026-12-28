document.querySelectorAll("[data-password-toggle]").forEach((button) => {
  const input = document.getElementById(button.dataset.passwordToggle);
  if (!input) return;

  button.addEventListener("click", () => {
    const showPassword = input.type === "password";
    input.type = showPassword ? "text" : "password";
    const label = showPassword ? "Hide password" : "Show password";
    button.setAttribute("aria-label", label);
    button.title = label;
  });
});

const fileInput = document.getElementById("file");
const fileLabel = document.querySelector("[data-file-label]");
if (fileInput && fileLabel) {
  fileInput.addEventListener("change", () => {
    const selectedFile = fileInput.files?.[0];
    fileLabel.textContent = selectedFile
      ? `File selected: ${selectedFile.name}`
      : "Choose a file";
  });
}

document.querySelectorAll("[data-copy-text]").forEach((button) => {
  const originalLabel = button.dataset.copyLabel || button.textContent.trim();
  let resetTimer = null;

  button.addEventListener("click", async () => {
    const value = button.dataset.copyText || "";
    if (!value) return;

    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "Copied";
    } catch {
      const helper = document.createElement("textarea");
      helper.value = value;
      helper.setAttribute("readonly", "");
      helper.style.position = "fixed";
      helper.style.opacity = "0";
      document.body.appendChild(helper);
      helper.select();
      document.execCommand("copy");
      document.body.removeChild(helper);
      button.textContent = "Copied";
    }

    window.clearTimeout(resetTimer);
    resetTimer = window.setTimeout(() => {
      button.textContent = originalLabel;
    }, 1800);
  });
});

const decryptDialog = document.getElementById("decrypt-dialog");
const decryptForm = document.getElementById("decrypt-file-form");
const decryptPin = document.getElementById("decrypt-crypto-pin");
const decryptFilename = document.querySelector("[data-decrypt-target-name]");

if (decryptDialog && decryptForm && decryptPin && decryptFilename) {
  document.querySelectorAll("[data-decrypt-url]").forEach((button) => {
    button.addEventListener("click", () => {
      decryptForm.action = button.dataset.decryptUrl;
      decryptFilename.textContent = button.dataset.decryptFilename;
      decryptPin.value = "";
      decryptPin.type = "password";
      const toggle = decryptDialog.querySelector("[data-password-toggle]");
      toggle?.setAttribute("aria-label", "Show Encryption / Decryption PIN");
      if (toggle) toggle.title = "Show Encryption / Decryption PIN";
      decryptDialog.showModal();
      decryptPin.focus();
    });
  });

  document.querySelector("[data-close-decrypt-dialog]")?.addEventListener("click", () => {
    decryptDialog.close();
  });

  decryptDialog.addEventListener("close", () => {
    decryptPin.value = "";
  });
}

const deleteDialog = document.getElementById("delete-dialog");
const deleteForm = document.getElementById("delete-file-form");
const deletePin = document.getElementById("delete-pin");
const deleteFilename = document.querySelector("[data-delete-target-name]");

if (deleteDialog && deleteForm && deletePin && deleteFilename) {
  document.querySelectorAll("[data-delete-url]").forEach((button) => {
    button.addEventListener("click", () => {
      deleteForm.action = button.dataset.deleteUrl;
      deleteFilename.textContent = button.dataset.deleteFilename;
      deletePin.value = "";
      deletePin.type = "password";
      const toggle = deleteDialog.querySelector("[data-password-toggle]");
      toggle?.setAttribute("aria-label", "Show Delete PIN");
      if (toggle) toggle.title = "Show Delete PIN";
      deleteDialog.showModal();
      deletePin.focus();
    });
  });

  document.querySelector("[data-close-delete-dialog]")?.addEventListener("click", () => {
    deleteDialog.close();
  });

  deleteDialog.addEventListener("close", () => {
    deletePin.value = "";
  });
}