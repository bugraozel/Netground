import { t } from "./i18n.js";
/**
 * Zero-Trust cryptographic verification badge and popover card.
 *
 * Strictly reflects live `CryptoProofView` values returned by Rust:
 * never fabricates `verified: true` when proof is absent, unsigned, or failed.
 */

import { createIcon } from "./icons.js";

const STATUS_VERIFIED = "Doğrulandı (Ed25519 + ML-DSA-65)";
const STATUS_UNSIGNED_LOCAL = "Yerel Değişiklik — İmzalanmadı";
const STATUS_FAILED = "Doğrulama Başarısız";

let activePopoverCleanup = null;
let activeTriggerEl = null;

/**
 * Format a Unix epoch timestamp (seconds) into a readable Turkish local timestamp.
 * @param {number | null | undefined} unixSeconds
 * @returns {string}
 */
export function formatUnixTime(unixSeconds) {
  if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds) || unixSeconds <= 0) {
    return "—";
  }
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  return date.toLocaleString(globalThis.document?.documentElement.lang || "tr", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function classifyProof(proof) {
  if (!proof || typeof proof !== "object") {
    return {
      variant: "unsigned",
      icon: "shield-alert",
      label: t(STATUS_UNSIGNED_LOCAL),
    };
  }
  if (proof.verified === true) {
    return {
      variant: "verified",
      icon: "shield-check",
      label: t(STATUS_VERIFIED),
    };
  }
  if (proof.status_label === STATUS_UNSIGNED_LOCAL) {
    return {
      variant: "unsigned",
      icon: "shield-alert",
      label: t(STATUS_UNSIGNED_LOCAL),
    };
  }
  return {
    variant: "failed",
    icon: "shield-x",
    label: t(STATUS_FAILED),
  };
}

/**
 * Dismiss any open Zero-Trust verification popover and restore focus.
 */
export function closeSecurityPopover() {
  if (activePopoverCleanup) {
    const cleanup = activePopoverCleanup;
    activePopoverCleanup = null;
    cleanup();
  }
  const root = document.getElementById("security-popover-root");
  if (root) {
    root.replaceChildren();
  }
  if (activeTriggerEl) {
    activeTriggerEl.setAttribute("aria-expanded", "false");
    if (typeof activeTriggerEl.focus === "function") {
      activeTriggerEl.focus();
    }
    activeTriggerEl = null;
  }
}

/**
 * Open the Zero-Trust cryptographic verification popover anchored via CSS placement class.
 *
 * @param {object | null} proof
 * @param {HTMLElement | null} triggerEl
 * @param {{ placement?: "top-right" | "bottom-left", titleOverride?: string }} [options]
 */
export function openSecurityPopover(proof, triggerEl = null, options = {}) {
  const wasSameTrigger = triggerEl && activeTriggerEl === triggerEl;
  closeSecurityPopover();
  if (wasSameTrigger) {
    return;
  }

  const root = document.getElementById("security-popover-root");
  if (!root) {
    return;
  }

  const { placement = "top-right", titleOverride = "" } = options;
  const info = classifyProof(proof);

  const card = document.createElement("div");
  card.className =
    placement === "bottom-left"
      ? "zt-popover zt-popover--bottom-left"
      : "zt-popover zt-popover--top-right";
  card.setAttribute("role", "dialog");
  card.setAttribute("aria-label", t("Sıfır Güven Kriptografik Doğrulama Özeti"));

  const header = document.createElement("div");
  header.className = "zt-popover-header";

  const title = document.createElement("div");
  title.className = `zt-popover-title zt-popover-title--${info.variant}`;
  title.appendChild(createIcon(info.icon, { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = titleOverride || info.label;
  title.appendChild(titleText);

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", t("Doğrulama özetini kapat"));
  closeBtn.appendChild(createIcon("x", { size: 15 }));
  closeBtn.addEventListener("click", () => closeSecurityPopover());

  header.append(title, closeBtn);

  const body = document.createElement("div");
  body.className = "zt-popover-body";

  const rows = [
    [t("Durum"), info.label],
    [t("İmza Şeması"), proof?.signature_scheme || "Ed25519 + ML-DSA-65"],
    [
      t("CMT-4 Anahtar Taahhüdü"),
      proof?.key_commitment_verified === true ? t("Doğrulandı") : t("Doğrulanmadı"),
    ],
    ["Epoch", proof && typeof proof.epoch === "number" ? `Epoch ${proof.epoch}` : "—"],
    [
      t("Manifest Sırası"),
      proof && typeof proof.manifest_seq === "number" ? `#${proof.manifest_seq}` : "—",
    ],
    [t("Durum Kökü (state_root)"), proof?.state_root_fingerprint || "—"],
    [t("Yazar Anahtar Özeti"), proof?.author_pubkey_hash || "—"],
    [
      "Commit",
      proof?.commit_oid ? `#${String(proof.commit_oid).slice(0, 8)}` : "—",
    ],
    [t("Zaman Damgası"), formatUnixTime(proof?.timestamp_unix)],
    [
      t("Satır Değişimi"),
      `+${Number(proof?.changed_lines_added ?? 0)} / -${Number(proof?.changed_lines_removed ?? 0)}`,
    ],
  ];

  for (const [label, value] of rows) {
    const row = document.createElement("div");
    row.className = "zt-popover-row";

    const labelEl = document.createElement("span");
    labelEl.className = "zt-popover-label";
    labelEl.textContent = label;

    const valueEl = document.createElement("span");
    valueEl.className = "zt-popover-value";
    valueEl.textContent = String(value);

    row.append(labelEl, valueEl);
    body.appendChild(row);
  }

  const footer = document.createElement("div");
  footer.className = "zt-popover-footer";
  const footerLeft = document.createElement("span");
  footerLeft.textContent = t("Canlı ng-crypto / ng-core doğrulaması");
  const footerRight = document.createElement("span");
  footerRight.className = "mono";
  footerRight.textContent = "ML-KEM-768 + ML-DSA-65";
  footer.append(footerLeft, footerRight);
  if (proof?.status_label && proof.status_label !== info.label) footerLeft.title = proof.status_label;

  card.append(header, body, footer);
  root.replaceChildren(card);

  if (triggerEl) {
    activeTriggerEl = triggerEl;
    triggerEl.setAttribute("aria-expanded", "true");
  }
  closeBtn.focus();

  function onKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeSecurityPopover();
    }
  }

  function onDocumentClick(event) {
    if (card.contains(event.target)) {
      return;
    }
    if (triggerEl && triggerEl.contains(event.target)) {
      return;
    }
    closeSecurityPopover();
  }

  let disposed = false;
  document.addEventListener("keydown", onKeydown, true);
  const clickTimer = globalThis.setTimeout(() => {
    if (!disposed) {
      document.addEventListener("click", onDocumentClick);
    }
  }, 0);

  activePopoverCleanup = () => {
    disposed = true;
    globalThis.clearTimeout(clickTimer);
    document.removeEventListener("keydown", onKeydown, true);
    document.removeEventListener("click", onDocumentClick);
  };
}

/**
 * Create a clickable Zero-Trust verification badge button that opens the proof popover.
 *
 * @param {object | null} proof
 * @param {{ compact?: boolean, placement?: "top-right" | "bottom-left", className?: string }} [options]
 * @returns {HTMLButtonElement}
 */
export function createVerificationBadge(proof, options = {}) {
  const { compact = false, placement = "top-right", className = "" } = options;
  const info = classifyProof(proof);

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = className
    ? `zt-badge zt-badge--${info.variant} ${className}`
    : `zt-badge zt-badge--${info.variant}`;
  btn.setAttribute("aria-haspopup", "dialog");
  btn.setAttribute("aria-expanded", "false");
  btn.setAttribute("title", info.label);

  btn.appendChild(createIcon(info.icon, { size: 13 }));

  const text = document.createElement("span");
  if (compact) {
    text.textContent =
      info.variant === "verified"
        ? t("Doğrulandı")
        : info.variant === "unsigned"
          ? t("İmzalanmadı")
          : t("Başarısız");
  } else {
    text.textContent = info.label;
  }
  btn.appendChild(text);

  btn.addEventListener("click", (event) => {
    event.stopPropagation();
    openSecurityPopover(proof, btn, { placement });
  });

  return btn;
}
