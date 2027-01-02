import { t } from "./i18n.js";
/**
 * Canonical Tauri 2 IPC bridge for `ng-desktop`.
 *
 * All cryptographic operations, `ng-core`/`ng-vcs`/`ng-mcp` orchestration,
 * and optional local/BYOK AI calls execute strictly inside Rust behind
 * `window.__TAURI__.core.invoke`. The WebView CSP allows only Tauri IPC connections.
 *
 * Command parameter keys use camelCase to match Tauri 2's default command
 * argument deserialization into Rust `snake_case` parameters.
 */

export const COMMANDS = Object.freeze({
  // Overview & Identity
  GET_OVERVIEW: "get_overview",
  PROJECT_MENU_ACTION: "project_menu_action",
  SET_SERVER_URL: "set_server_url",
  INIT_IDENTITY: "init_identity",
  EXPORT_INVITE_BUNDLE: "export_invite_bundle",
  EXPORT_RECOVERY_KIT: "export_recovery_kit",

  // Repos & VCS
  INIT_REPO: "init_repo",
  CLONE_REPO: "clone_repo",
  LIST_REPO_FILES: "list_repo_files",
  READ_REPO_FILE: "read_repo_file",
  GET_REPO_STATUS: "get_repo_status",
  SWITCH_BRANCH: "switch_branch",
  LIST_WORK: "list_work",
  CHANGE_WORK: "change_work",
  GET_REPO_DIFF: "get_repo_diff",
  GET_COMMIT_DIFF: "get_commit_diff",
  GET_COMMIT_HISTORY: "get_commit_history",
  GET_CRYPTO_PROOF: "get_crypto_proof",
  COMMIT_AND_PUSH: "commit_and_push",
  SAVE_PROJECT_CHANGES: "save_project_changes",
  PUBLISH_SAVED_CHANGES: "publish_saved_changes",
  FETCH_REPO: "fetch_repo",
  PULL_REPO: "pull_repo",

  // Encrypted Channels & Chat-Code Bridge
  SAVE_CONVERSATION: "save_conversation",
  LIST_CHANNELS: "list_channels",
  UPDATE_CHAT_CHANNEL: "update_chat_channel",
  CREATE_PRIVATE_CHANNEL: "create_private_channel",
  UPDATE_PRIVATE_CHANNEL_MEMBERS: "update_private_channel_members",
  LIST_PRIVATE_CHANNELS: "list_private_channels",
  PICK_ATTACHMENT_FILE_DIALOG: "pick_attachment_file_dialog",
  SEND_ATTACHMENT: "send_attachment",
  GET_ATTACHMENT_PREVIEW: "get_attachment_preview",
  SAVE_ATTACHMENT: "save_attachment",
  SET_PROFILE_AVATAR: "set_profile_avatar",
  LIST_MEMBER_AVATARS: "list_member_avatars",
  LIST_MEMBER_ACTIVITY: "list_member_activity",
  READ_CHANNEL_MESSAGES: "read_channel_messages",
  SET_MESSAGE_MARK: "set_message_mark",
  SEND_CHANNEL_MESSAGE: "send_channel_message",
  SET_CHAT_MESSAGE_HIDDEN: "set_chat_message_hidden",
  SEND_COMMIT_PING: "send_commit_ping",
  SEND_REVIEW_COMMENT: "send_review_comment",
  LIST_REPO_MEMBERS: "list_repo_members",
  SAVE_MEMBER_PROFILE_DRAFT: "save_member_profile_draft",
  EXCHANGE_MEMBER_PROFILE: "exchange_member_profile",
  SEARCH_PALETTE: "search_palette",

  // Backup & Security
  LIST_SNAPSHOTS: "list_snapshots",
  CREATE_SNAPSHOT: "create_snapshot",
  EXPORT_COLD_BACKUP: "export_cold_backup",
  RESTORE_COLD_BACKUP: "restore_cold_backup",
  UPDATE_REPO_POLICY: "update_repo_policy",
  INVITE_MEMBER: "invite_member",
  CREATE_INVITE_GRANT: "create_invite_grant",
  LIST_INVITE_GRANTS: "list_invite_grants",
  REVOKE_INVITE_GRANT: "revoke_invite_grant",
  ADMIT_MEMBER_WITH_INVITE: "admit_member_with_invite",
  ACCEPT_LEAVE: "accept_leave",
  LEAVE_REQUEST: "leave_request",
  TRANSFER_ADMIN: "transfer_admin",
  SET_MEMBER_ROLE: "set_member_role",
  LIST_TASK_LABELS: "list_task_labels",
  UPDATE_TASK_LABELS: "update_task_labels",
  REVOKE_MEMBER: "revoke_member",

  // MCP & Live Approvals
  GET_MCP_CONFIG: "get_mcp_config",
  LIST_MCP_GRANTS: "list_mcp_grants",
  SET_MCP_GRANT: "set_mcp_grant",
  REVOKE_MCP_GRANT: "revoke_mcp_grant",
  READ_MCP_AUDIT: "read_mcp_audit",
  LIST_PENDING_APPROVALS: "list_pending_approvals",
  RESOLVE_APPROVAL: "resolve_approval",

  // AI Review & Drafting Assistant
  AI_BUILD_CONTEXT_PREVIEW: "ai_build_context_preview",
  AI_RUN_ASSISTANT: "ai_run_assistant",

  // P2P & local project tools
  INIT_IDENTITY_P2P: "init_identity_p2p",
  INIT_REPO_P2P: "init_repo_p2p",
  CLONE_REPO_P2P: "clone_repo_p2p",
  GET_P2P_STATUS: "get_p2p_status",
  GET_REPO_P2P_TICKET: "get_repo_p2p_ticket",
  ADD_P2P_PEER: "add_p2p_peer",
  REMOVE_P2P_PEER: "remove_p2p_peer",
  SYNC_P2P_REPO: "sync_p2p_repo",
  LIST_P2P_EQUIVOCATIONS: "list_p2p_equivocations",
  PICK_FOLDER_DIALOG: "pick_folder_dialog",
  CREATE_PROJECT_FROM_TEMPLATE: "create_project_from_template",
  DETECT_AND_INSTALL_MCP_CLIENT: "detect_and_install_mcp_client",
  PREVIEW_MCP_CONFIG: "preview_mcp_config",
  DISCONNECT_MCP_CLIENT: "disconnect_mcp_client",
  RESTORE_TIME_MACHINE_COMMIT: "restore_time_machine_commit",
  GET_AI_CHANGE_SUMMARY: "get_ai_change_summary",
});

export const EVENTS = Object.freeze({
  APPROVAL_REQUESTED: "netground://approval-requested",
  REPO_SIGNAL: "netground://repo-signal",
});

function getTauriInvoke() {
  const invoke = globalThis.window?.__TAURI__?.core?.invoke;
  return typeof invoke === "function" ? invoke : null;
}

function getTauriListen() {
  const listen = globalThis.window?.__TAURI__?.event?.listen;
  return typeof listen === "function" ? listen : null;
}

/**
 * Returns true when running inside the Tauri 2 WebView with `withGlobalTauri`.
 * @returns {boolean}
 */
export function hasTauriRuntime() {
  return getTauriInvoke() !== null;
}

/**
 * Invoke a canonical Rust `#[tauri::command]`.
 * Fails loudly when the Tauri runtime is absent instead of fabricating data.
 *
 * @template T
 * @param {string} command
 * @param {Record<string, unknown>} [args]
 * @returns {Promise<T>}
 */
export async function invokeCommand(command, args = {}) {
  const invoke = getTauriInvoke();
  if (!invoke) {
    throw new Error(t("Tauri çalışma zamanı bulunamadı: {command}", {command}));
  }
  return invoke(command, args);
}

/**
 * Subscribe to a backend-emitted Tauri event.
 * Gracefully returns a no-op unsubscribe callback if `window.__TAURI__.event.listen` is absent.
 *
 * @param {string} eventName
 * @param {(event: { event: string, payload: unknown }) => void} handler
 * @returns {Promise<() => void>}
 */
export async function listenEvent(eventName, handler) {
  const listen = getTauriListen();
  if (!listen || typeof handler !== "function") {
    return () => {};
  }
  const unlisten = await listen(eventName, handler);
  return typeof unlisten === "function" ? unlisten : () => {};
}

// --- Overview & Identity ---

export function projectMenuAction(repoId, action, fields = {}) {
  return invokeCommand(COMMANDS.PROJECT_MENU_ACTION, { repoId, action, expected: fields.expected, name: fields.name });
}

export function getOverview() {
  return invokeCommand(COMMANDS.GET_OVERVIEW);
}

export function setServerUrl(serverUrl) {
  return invokeCommand(COMMANDS.SET_SERVER_URL, { serverUrl });
}

export function initIdentity(serverUrl, inviteCode = null) {
  return invokeCommand(COMMANDS.INIT_IDENTITY, { serverUrl, inviteCode });
}

export function exportInviteBundle(outPath = null) {
  return invokeCommand(COMMANDS.EXPORT_INVITE_BUNDLE, { outPath });
}

export function exportRecoveryKit(passphrase, outPath) {
  return invokeCommand(COMMANDS.EXPORT_RECOVERY_KIT, { passphrase, outPath });
}

// --- Repos & VCS ---

export function initRepo(path, repoName, policy) {
  return invokeCommand(COMMANDS.INIT_REPO, { path, repoName, policy });
}

export function cloneRepo(repoId, destPath) {
  return invokeCommand(COMMANDS.CLONE_REPO, { repoId, destPath });
}

export function listRepoFiles(repoId, rev = null) {
  return invokeCommand(COMMANDS.LIST_REPO_FILES, { repoId, rev });
}

export function readRepoFile(repoId, relPath, rev = null) {
  return invokeCommand(COMMANDS.READ_REPO_FILE, { repoId, relPath, rev });
}

export function listWork(repoId) {
  return invokeCommand(COMMANDS.LIST_WORK, {repoId});
}

export function changeWork(repoId, change) {
  return invokeCommand(COMMANDS.CHANGE_WORK, {repoId, change});
}

export function switchBranch(repoId, current, expectedHead, target, expectedTip) {
  return invokeCommand(COMMANDS.SWITCH_BRANCH, { repoId, current, expectedHead, target, expectedTip });
}

export function getRepoStatus(repoId) {
  return invokeCommand(COMMANDS.GET_REPO_STATUS, { repoId });
}

export function getRepoDiff(repoId, baseRev = null, targetRev = null) {
  return invokeCommand(COMMANDS.GET_REPO_DIFF, { repoId, baseRev, targetRev });
}

export function getCommitDiff(repoId, commitOid) {
  return invokeCommand(COMMANDS.GET_COMMIT_DIFF, { repoId, commitOid });
}

export function getCommitHistory(repoId, rev = null, limit = 50) {
  return invokeCommand(COMMANDS.GET_COMMIT_HISTORY, { repoId, rev, limit });
}

export function getCryptoProof(repoId, commitOid = null) {
  return invokeCommand(COMMANDS.GET_CRYPTO_PROOF, { repoId, commitOid });
}

export function commitAndPush({
  repoId,
  commitMessage,
  authorName,
  authorEmail,
  paths = null,
  pingMessage = null,
}) {
  return invokeCommand(COMMANDS.COMMIT_AND_PUSH, {
    repoId,
    commitMessage,
    authorName,
    authorEmail,
    paths,
    pingMessage,
  });
}

export function fetchRepo(repoId) {
  return invokeCommand(COMMANDS.FETCH_REPO, { repoId });
}

export function pullRepo(repoId, remoteRef = null) {
  return invokeCommand(COMMANDS.PULL_REPO, { repoId, remoteRef });
}

// --- Encrypted Channels & Chat-Code Bridge ---

export function saveConversation(repoId, channel, value) {
  return invokeCommand(COMMANDS.SAVE_CONVERSATION, { repoId, channel, value });
}

export function listChannels(repoId) {
  return invokeCommand(COMMANDS.LIST_CHANNELS, { repoId });
}

export function updateChatChannel(repoId, channel, name, archive, restore = false, details = null) {
  return invokeCommand(COMMANDS.UPDATE_CHAT_CHANNEL, { repoId, channel, name, archive, restore, details });
}

export function readChannelMessages(repoId, channelFilter = null) {
  return invokeCommand(COMMANDS.READ_CHANNEL_MESSAGES, { repoId, channelFilter });
}

export function saveProjectChanges(repoId, message, authorName, authorEmail) {
  return invokeCommand(COMMANDS.SAVE_PROJECT_CHANGES, { repoId, message, authorName, authorEmail });
}

export function publishSavedChanges(repoId, expectedHead, pingMessage) {
  return invokeCommand(COMMANDS.PUBLISH_SAVED_CHANGES, { repoId, expectedHead, pingMessage });
}

export function setChatMessageHidden(repoId, messageId, hidden) {
  return invokeCommand(COMMANDS.SET_CHAT_MESSAGE_HIDDEN, { repoId, messageId, hidden });
}

export function setMessageMark(repoId, channel, target, kind, enabled) {
  return invokeCommand(COMMANDS.SET_MESSAGE_MARK, { repoId, channel, target, kind, enabled });
}

export function sendChannelMessage(repoId, channel, message, replyTo = null, revision = null, mentions = []) {
  return invokeCommand(COMMANDS.SEND_CHANNEL_MESSAGE, { repoId, channel, message, replyTo, revision, mentions });
}

export function sendCommitPing(repoId, message, commitOid = null) {
  return invokeCommand(COMMANDS.SEND_COMMIT_PING, { repoId, message, commitOid });
}

export function sendReviewComment({
  repoId,
  commitOid,
  filePath,
  startLine,
  endLine,
  body,
  status = "CommentOnly",
}) {
  return invokeCommand(COMMANDS.SEND_REVIEW_COMMENT, {
    repoId,
    commitOid,
    filePath,
    startLine,
    endLine,
    body,
    status,
  });
}

export function listRepoMembers(repoId) {
  return invokeCommand(COMMANDS.LIST_REPO_MEMBERS, { repoId });
}

export function saveMemberProfileDraft(repoId, displayName, requestedUsername) {
  return invokeCommand(COMMANDS.SAVE_MEMBER_PROFILE_DRAFT, { repoId, displayName, requestedUsername });
}

export function exchangeMemberProfile(repoId, exchange) {
  return invokeCommand(COMMANDS.EXCHANGE_MEMBER_PROFILE, { repoId, exchange });
}

export function searchPalette(query = "") {
  return invokeCommand(COMMANDS.SEARCH_PALETTE, { query });
}

// --- Backup & Security ---

export function listSnapshots(repoId) {
  return invokeCommand(COMMANDS.LIST_SNAPSHOTS, { repoId });
}

export function createSnapshot(repoId, label) {
  return invokeCommand(COMMANDS.CREATE_SNAPSHOT, { repoId, label });
}

export function exportColdBackup(repoId, outFile) {
  return invokeCommand(COMMANDS.EXPORT_COLD_BACKUP, { repoId, outFile });
}

export function restoreColdBackup({
  backupFile,
  recoveryKitPath,
  passphrase,
  destDir,
}) {
  return invokeCommand(COMMANDS.RESTORE_COLD_BACKUP, {
    backupFile,
    recoveryKitPath,
    passphrase,
    destDir,
  });
}

export function updateRepoPolicy(repoId, patch) {
  return invokeCommand(COMMANDS.UPDATE_REPO_POLICY, { repoId, patch });
}

export function inviteMember(repoId, inviteJson, role = "Member") {
  return invokeCommand(COMMANDS.INVITE_MEMBER, { repoId, inviteJson, role });
}

export function createInviteGrant(
  repoId,
  role,
  ttlHours,
  maxUses,
  audienceInviteJson = null,
  note = null,
) {
  return invokeCommand(COMMANDS.CREATE_INVITE_GRANT, {
    repoId,
    role,
    ttlHours,
    maxUses,
    audienceInviteJson,
    note,
  });
}

export function listInviteGrants(repoId) {
  return invokeCommand(COMMANDS.LIST_INVITE_GRANTS, { repoId });
}

export function revokeInviteGrant(repoId, inviteId, reason = "manual") {
  return invokeCommand(COMMANDS.REVOKE_INVITE_GRANT, {
    repoId,
    inviteId,
    reason,
  });
}

export function admitMemberWithInvite(repoId, inviteId, memberInviteJson) {
  return invokeCommand(COMMANDS.ADMIT_MEMBER_WITH_INVITE, {
    repoId,
    inviteId,
    memberInviteJson,
  });
}

export function revokeMember(repoId, pubkeyHashHex) {
  return invokeCommand(COMMANDS.REVOKE_MEMBER, { repoId, pubkeyHashHex });
}

export function listTaskLabels(repoId) {
  return invokeCommand(COMMANDS.LIST_TASK_LABELS, { repoId });
}

export function updateTaskLabels(repoId, change) {
  return invokeCommand(COMMANDS.UPDATE_TASK_LABELS, { repoId, change });
}

export function leaveRequest(repoId, expected) {
  return invokeCommand(COMMANDS.LEAVE_REQUEST, { repoId, expected });
}

export function acceptLeave(repoId, target, request) {
  return invokeCommand(COMMANDS.ACCEPT_LEAVE, { repoId, target, request });
}

export function transferAdmin(repoId, target, expected) {
  return invokeCommand(COMMANDS.TRANSFER_ADMIN, {repoId, target, expected});
}

export function setMemberRole(repoId, pubkeyHashHex, role) {
  return invokeCommand(COMMANDS.SET_MEMBER_ROLE, { repoId, pubkeyHashHex, role });
}

// --- MCP & Live Approvals ---

export function getMcpConfig(client, ngBinaryPath = null) {
  return invokeCommand(COMMANDS.GET_MCP_CONFIG, { client, ngBinaryPath });
}

export function listMcpGrants(agentId = null) {
  return invokeCommand(COMMANDS.LIST_MCP_GRANTS, { agentId });
}

export function setMcpGrant(agentId, repoId, tier) {
  return invokeCommand(COMMANDS.SET_MCP_GRANT, { agentId, repoId, tier });
}

export function revokeMcpGrant(agentId, repoId) {
  return invokeCommand(COMMANDS.REVOKE_MCP_GRANT, { agentId, repoId });
}

export function readMcpAudit() {
  return invokeCommand(COMMANDS.READ_MCP_AUDIT);
}

export function listPendingApprovals() {
  return invokeCommand(COMMANDS.LIST_PENDING_APPROVALS);
}

export function resolveApproval(requestId, approved) {
  return invokeCommand(COMMANDS.RESOLVE_APPROVAL, { requestId, approved });
}

// --- AI Review & Drafting Assistant ---

export function aiBuildContextPreview(repoId, selectedPaths, includeDiff = false) {
  return invokeCommand(COMMANDS.AI_BUILD_CONTEXT_PREVIEW, {
    repoId,
    selectedPaths,
    includeDiff,
  });
}

export function aiRunAssistant({
  config,
  repoId,
  selectedPaths,
  includeDiff = false,
  mode = "CodeReview",
  prompt,
}) {
  return invokeCommand(COMMANDS.AI_RUN_ASSISTANT, {
    config,
    repoId,
    selectedPaths,
    includeDiff,
    mode,
    prompt,
  });
}
export function initIdentityP2p() {
  return invokeCommand(COMMANDS.INIT_IDENTITY_P2P, {});
}

export function initRepoP2p(path, repoName, policy) {
  return invokeCommand(COMMANDS.INIT_REPO_P2P, { path, repoName, policy });
}

export function cloneRepoP2p(ticket, destPath) {
  return invokeCommand(COMMANDS.CLONE_REPO_P2P, { ticket, destPath });
}

export function getP2pStatus(repoId) {
  return invokeCommand(COMMANDS.GET_P2P_STATUS, { repoId });
}

export function getRepoP2pTicket(repoId, peerNodeId = null) {
  return invokeCommand(COMMANDS.GET_REPO_P2P_TICKET, { repoId, peerNodeId });
}

export function addP2pPeer(repoId, ticket) {
  return invokeCommand(COMMANDS.ADD_P2P_PEER, { repoId, ticket });
}

export function removeP2pPeer(repoId, nodeId) {
  return invokeCommand(COMMANDS.REMOVE_P2P_PEER, { repoId, nodeId });
}

export function syncP2pRepo(repoId) {
  return invokeCommand(COMMANDS.SYNC_P2P_REPO, { repoId });
}

export function listP2pEquivocations(repoId) {
  return invokeCommand(COMMANDS.LIST_P2P_EQUIVOCATIONS, { repoId });
}

export function pickFolderDialog() {
  return invokeCommand(COMMANDS.PICK_FOLDER_DIALOG, {});
}

export function createProjectFromTemplate(path, template) {
  return invokeCommand(COMMANDS.CREATE_PROJECT_FROM_TEMPLATE, { path, template });
}

export function detectAndInstallMcpClient(client, ngBinaryPath, repoId, reviewedPath) {
  return invokeCommand(COMMANDS.DETECT_AND_INSTALL_MCP_CLIENT, {
    client, ngBinaryPath, repoId, reviewedPath,
  });
}

export function previewMcpConfig(client) {
  return invokeCommand(COMMANDS.PREVIEW_MCP_CONFIG, { client });
}

export function disconnectMcpClient(client, ngBinaryPath, reviewedPath) {
  return invokeCommand(COMMANDS.DISCONNECT_MCP_CLIENT, { client, ngBinaryPath, reviewedPath });
}

export function restoreTimeMachineCommit(repoId, commitOid) {
  return invokeCommand(COMMANDS.RESTORE_TIME_MACHINE_COMMIT, { repoId, commitOid });
}

export function getAiChangeSummary(repoId) {
  return invokeCommand(COMMANDS.GET_AI_CHANGE_SUMMARY, { repoId });
}

export function createPrivateChannel(
  repoId,
  title,
  topic,
  memberHashes,
  historyPolicy = "from_join",
) {
  return invokeCommand(COMMANDS.CREATE_PRIVATE_CHANNEL, {
    repoId,
    title,
    topic,
    memberHashes,
    historyPolicy,
  });
}

export function updatePrivateChannelMembers(
  repoId,
  channelId,
  memberHashes,
  title = null,
  topic = null,
) {
  return invokeCommand(COMMANDS.UPDATE_PRIVATE_CHANNEL_MEMBERS, {
    repoId,
    channelId,
    memberHashes,
    title,
    topic,
  });
}

export function listPrivateChannels(repoId) {
  return invokeCommand(COMMANDS.LIST_PRIVATE_CHANNELS, { repoId });
}

export function pickAttachmentFileDialog() {
  return invokeCommand(COMMANDS.PICK_ATTACHMENT_FILE_DIALOG, {});
}

export function sendAttachment(repoId, channel, filePath, caption = "") {
  return invokeCommand(COMMANDS.SEND_ATTACHMENT, {
    repoId,
    channel,
    filePath,
    caption,
  });
}

export function getAttachmentPreview(repoId, attachmentId) {
  return invokeCommand(COMMANDS.GET_ATTACHMENT_PREVIEW, {
    repoId,
    attachmentId,
  });
}

export function saveAttachment(repoId, attachmentId, destPath = null) {
  return invokeCommand(COMMANDS.SAVE_ATTACHMENT, {
    repoId,
    attachmentId,
    destPath,
  });
}

export function setProfileAvatar(repoId, filePath = null) {
  return invokeCommand(COMMANDS.SET_PROFILE_AVATAR, { repoId, filePath });
}

export function listMemberAvatars(repoId) {
  return invokeCommand(COMMANDS.LIST_MEMBER_AVATARS, { repoId });
}

export function listMemberActivity(repoId) {
  return invokeCommand(COMMANDS.LIST_MEMBER_ACTIVITY, { repoId });
}
