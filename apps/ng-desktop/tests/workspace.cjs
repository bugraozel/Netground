// Run with Node, Playwright and Microsoft Edge. No local account or network service required.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const path = require('node:path');
const ui = path.resolve(__dirname, '../ui');
const server = http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  const file = path.join(ui, pathname === '/' ? 'index.html' : pathname);
  if (!file.startsWith(ui + path.sep)) return res.writeHead(404).end();
  try {
    const contents = await fs.readFile(file);
    res.setHeader('Content-Type', { html: 'text/html', js: 'text/javascript', css: 'text/css' }[file.split('.').pop()] + '; charset=utf-8');
    res.end(contents);
  } catch {
    res.writeHead(404).end();
  }
});

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({
    channel: 'msedge',
    args: ['--no-first-run'],
  });
  try {
    const context = await browser.newContext({ viewport: { width: Number(process.env.NG_TEST_VIEWPORT_WIDTH || 1024), height: Number(process.env.NG_TEST_HEIGHT || 768) }, deviceScaleFactor: Number(process.env.NG_TEST_SCALE || 1) });
    await context.addInitScript(() => {
      const repo = { repo_id: 'test', repo_name: 'Örnek', channels: ['genel'], epoch: 0, sync_mode: 'Server' };
      const members = [
        { user_pubkey_hash: 'a'.repeat(64), is_self: true, role: 'Admin' },
        { user_pubkey_hash: 'b'.repeat(64), role: 'ReadOnly', confirmed_profile: { display_name: 'Deniz', requested_username: 'deniz_2' } },
      ];
      for(let i=2;i<20;i++)members.push({user_pubkey_hash:i.toString(16).padStart(64,'0'), role:'Member',confirmed_profile:{display_name:'Üye Uzun Ad'.repeat(6),requested_username:'dev_'+i}});
      const labels = [];
      const channels = [{ id: 'genel', name: 'genel', archived: false, message_count: 1 }];
      if (['?member-channels', '?reader', '?moderator-channels'].includes(location.search)) {
        channels.push({ id: 'tasarim', name: 'tasarim-ekibi', archived: true, message_count: 1 });
      }
      if (location.search === '?moderator-channels') members[0].role = 'Moderator';
      if (location.search === '?member-channels') {
        members[0].role = 'Member';
        labels.push({ id: 'admin-label', name: 'Yönetici', member_hashes: [members[0].user_pubkey_hash] });
      }
      let mcpGrant;
      const signalListeners = new Map();
      let releaseProjectName;
      if (location.search === '?reader') members[0].role = 'ReadOnly';
      if (location.search === '?member') members[0].role = 'Member';
      if (location.hash === '#leave' && members[0].role !== 'Admin') members[2].role='Admin';
      window.emitSignal = (kind,seq) => signalListeners.get('netground://repo-signal')({
        payload: { repo_id: repo.repo_id, kind, seq },
      });
      if (location.search === '?p2p' || location.hash === '#leave') repo.sync_mode = 'P2p';
      if (location.search === '?p2p-notification') {
        repo.repo_id = 'a9fe0342-ba59-4aeb-912b-8c422570e530';
        repo.repo_name = repo.repo_id;
        repo.sync_mode = 'P2p';
        window.learnProjectName = new Promise(resolve => { releaseProjectName = resolve; });
        window.completeNameSync = name => releaseProjectName(name);
        window.emitProjectUpdate = () => signalListeners.get('netground://repo-signal')({
          payload: { repo_id: repo.repo_id, kind: 'p2p_updated' },
        });
      }
      if (['?empty','?first','?first-mention'].includes(location.search)) repo.repo_id = null;
      if (location.search === '?first-mention') {
        localStorage.setItem('netground.profile-name','Ece');
        localStorage.setItem('netground.username','ece_test');
      }
      const chat = {author_pubkey_hash:members[1].user_pubkey_hash, message_id: 'c'.repeat(64), channel: 'genel', kind: 'chat_note',
        message: 'Örnek sohbet mesajı', can_moderate: true, hidden: false, verified: true };
      if (location.search === '?actions') Object.assign(chat,{generation:0,can_edit:true,can_retract:true});
      window.__TAURI__ = {
        event: { listen: async (name, handler) => {
          signalListeners.set(name, handler);
          return () => signalListeners.delete(name);
        } },
        core: { invoke: async (command, args) => {
          (window.calls ??= []).push(command);
          switch (command) {
            case 'leave_request':
              if(args.expected!==repo.epoch || members[0].role==='Admin') throw Error('invalid');
              return 'ngleave1:sample';
            case 'accept_leave':
              if(args.target!==members[1]?.user_pubkey_hash || args.request!=='ngleave1:sample') throw Error('invalid');
              members.splice(1,1);
              return ++repo.epoch;
            case 'transfer_admin': {
              if(args.expected!==repo.epoch||args.target!==members[1].user_pubkey_hash) throw Error('bad transfer');
              members[0].role='Member';
              members[1].role='Admin';
              return ++repo.epoch;
            }
            case 'project_menu_action': {
              (window.menuCalls ??= []).push(args);
              if (args.action === 'reconnect') {
                if (!window.pick) return false;
                if (window.pick === 'wrong') throw Error('project_folder_mismatch');
                repo.connected = true;
              }
              if (args.action === 'rename') {
                if (args.expected !== repo.repo_name || members[0].role!=='Admin') throw Error('stale');
                repo.repo_name=args.name;
              }
              if (args.action === 'favorite') repo.favorite = true;
              if (args.action === 'hide') repo.hidden = true;
              if (args.action === 'restore') repo.hidden = false;
              return true;
            }
            case 'init_repo_p2p':
              Object.assign(repo,{repo_id:'new',repo_name:args.repoName,sync_mode:'P2p'});
              return structuredClone(repo);
            case 'get_overview':
              if (location.search === '?menu') {
                repo.connected ??= false;
                repo.local_path = 'C:/projects/' + '多'.repeat(120);
                return structuredClone({ identity: {}, project_links:[repo], workspaces:repo.hidden || !repo.connected ? [] : [repo] });
              }
              return { server_url: 'http://127.0.0.1:7890', identity: location.search === '?first' ? null : {}, workspaces: repo.repo_id ? [repo] : [] };
            case 'list_repo_members':
              if (location.hash === '#leave' && members.length < 20 && !window.releaseList)
                await new Promise(resolve => { window.releaseList = resolve; });
              return structuredClone(members);
            case 'save_member_profile_draft':
              members[0].profile_draft = {display_name:args.displayName,requested_username:args.requestedUsername};
              return null;
            case 'exchange_member_profile':
              if(args.exchange.action !== 'request') throw Error('wrong request');
              if(window.offline) throw Error('Çevrimdışı');
              if(members[0].role === 'Admin' && members[0].profile_draft.requested_username !== 'deniz_2') {
                members[0].confirmed_profile = members[0].profile_draft;
              }
              return null;
            case 'read_channel_messages':
              if (location.hash === '#attachments') return structuredClone([chat, ...(window.attachmentMsgs || [])]);
              if(location.hash==='#review')return [{...chat,kind:'review_comment',verified:true,
                message:'check this',file_path:'work.txt',line_range:[2,3],commit_oid:'a'.repeat(40),
                review_status:'changes_requested',marks:{resolved:!!window.done},author_pubkey_hash:'a'.repeat(64)}];
              if (window.revoked) throw Error('Forbidden');
              if (location.search === '?cursor') return [chat,...Array.from({length:40},(_,n)=>({
                ...chat,message:'new '+n,message_id:n.toString(16).padStart(64,'0')}))];
              if (location.search === '?search') {
                const text = {...chat,message:'Türkiye 日本',created_at_unix:1767268800};
                return [text,{...text,hidden:true,message:'secret 日本',message_id:'e'.repeat(64)}];
              }
              return args.channelFilter === 'genel' ? structuredClone([chat,...(window.responses || [])]) :
                structuredClone((window.privateMessages && window.privateMessages[args.channelFilter]) || []);
            case 'set_message_mark':
              if(location.hash==='#review' && args.kind==='resolved' && args.target===chat.message_id && args.channel==='genel'){
                window.done=args.enabled;return 1;
              }
              if(args.repoId !== repo.repo_id || args.target !== chat.message_id || args.channel !== 'genel') throw Error('Wrong mark');
              chat.marks ??= {pinned:false,reactions:{},mine:[]};
              if(args.kind==='pin') chat.marks.pinned=args.enabled;
              else {
                chat.marks.mine=args.enabled?[args.kind]:[];
                chat.marks.reactions=args.enabled?{[args.kind]:1}:{};
              }
              return 1;
            case 'send_channel_message':
              if (args.repoId !== repo.repo_id) throw Error('Wrong chat project');
              window.sentArgs = args;
              if (String(args.channel || '').startsWith('priv-')) {
                window.privateMessages ??= {};
                window.privateMessages[args.channel] ??= [];
                window.privateMessages[args.channel].push({
                  ...chat,
                  kind: 'private_message',
                  channel: args.channel,
                  message: args.message,
                  message_id: String(window.privateMessages[args.channel].length + 1).padStart(64, 'a'),
                  can_edit: false,
                  can_retract: false,
                  can_moderate: false,
                });
                const pch = channels.find(item => item.id === args.channel);
                if (pch) pch.message_count = window.privateMessages[args.channel].length;
                return window.privateMessages[args.channel].length;
              }
              if (args.revision) {
                const {target,generation,retract} = args.revision;
                if (target !== chat.message_id || generation !== chat.generation) throw Error('stale edit');
                chat.generation++;
                chat.message = retract ? '' : args.message;
                chat.retracted = retract;
                return 3;
              }
              if (args.replyTo) {
                window.responses = [{...chat,message_id:'d'.repeat(64),message:args.message,
                  is_reply:true,reply_to:args.replyTo,can_moderate:false,marks:undefined}];
                return 2;
              }
              chat.message = args.message;
              return 1;
            case 'sync_p2p_repo':
              if (location.hash === '#leave' && members.length < 20) await new Promise(resolve => { window.releaseSync = resolve; });
              if (args.repoId !== repo.repo_id) throw Error('Wrong sync project');
              return { warnings: window.offline ? ['unreachable'] : [], new_social_events: 0 };
            case 'set_chat_message_hidden':
              chat.hidden = args.hidden;
              return null;
            case 'list_work': return structuredClone(window.cards||[]);
            case 'change_work': {
              const {create,move}=args.change;
              if(create) window.cards=[{id:'d'.repeat(64),revision:'d'.repeat(64),draft:create,status:'todo'}];
              if(move && move.revision===window.cards[0].revision) window.cards[0].status=move.status;
              return 1;
            }
            case 'list_task_labels': return structuredClone(labels);
            case 'update_task_labels': {
              const [type, value] = Object.entries(args.change)[0];
              if (type === 'Create') labels.push({ ...value, member_hashes: [] });
              const label = labels.find(item => item.id === value.id);
              if (type === 'Rename') label.name = value.name;
              if (type === 'Assign') label.member_hashes = [members[1].user_pubkey_hash];
              if (type === 'Delete') labels.splice(labels.indexOf(label), 1);
              return null;
            }
            case 'get_p2p_status':
              if(args.repoId !== repo.repo_id) throw Error('Unexpected project');
              return { peers: [], epoch: 0, repo_id:repo.repo_id, records:1 };
            case 'fetch_repo':
              if (window.learnProjectName) {
                const name = await window.learnProjectName;
                if (name) repo.repo_name = name;
              }
              return { new_social_events: 0, warnings: [] };
            case 'get_commit_history':
              return [{oid:'a'.repeat(40),short_oid:'aaaaaaa',author_name:'abcd1234abcd1234',
                message_summary:'İlk kayıt',timestamp_unix:1700000000}];
            case 'get_ai_change_summary':
              return { untracked:['README.md'], added_lines: 1, removed_lines: 0 };
            case 'save_conversation':
              if (['?search','?draft'].includes(location.search)) {
                window.lastResume = args;
                sessionStorage.setItem('mock.'+args.channel,JSON.stringify(args.value));
              }
              return null;
            case 'list_channels':
              if (location.search === '?cursor') return channels.map(ch=>({...ch,resume:{last_read:chat.message_id}}));
              if (location.search === '?search') return channels.map(ch=>({...ch,unread:ch.id==='genel'?window.unread||0:0,
                resume:JSON.parse(sessionStorage.getItem('mock.'+ch.id)||'{}')}));
              if (location.search === '?draft') return [...channels,{id:'duyurular',name:'duyurular',unread:3}]
                .map(ch=>({...ch,resume:JSON.parse(sessionStorage.getItem('mock.'+ch.id)||'{}')}));
              return structuredClone(channels);
            case 'update_chat_channel': {
              if (args.name === 'genel') throw Error('Bu kanal adı zaten kullanılıyor.');
              const id = args.channel ?? args.name;
              let channel = channels.find(item => item.id === id);
              if (channel?.archived && (!args.restore || args.archive || args.name !== null || args.channel !== 'tasarim')) {
                throw Error('Expected an explicit restore by stable channel ID');
              }
              if (args.restore && window.rejectNextRestore) {
                window.rejectNextRestore = false;
                throw Error('Bu kanal adı zaten kullanılıyor.');
              }
              if (!channel) {
                channel = { id, message_count: 0 };
                channels.push(channel);
              }
              if (args.details) channel.details = args.details;
              channel.name = args.name ?? channel.name;
              channel.archived = args.archive;
              return structuredClone(channel);
            }
            case 'get_repo_diff': return args.baseRev && args.targetRev ? args.baseRev+'..'+args.targetRev : '';
            case 'switch_branch': window.branchArgs=args; return null;
            case 'get_repo_status': if(location.hash==='#branches') return {
              added:[], modified:location.search==='?dirty'?['work.txt']:[],deleted:[],untracked:[],
              head_branch:'main',head_oid:'a'.repeat(40),sync_state:'diverged',
              branches:{main:'a'.repeat(40),feature:'b'.repeat(40)}
            };
            return { added: [], modified: [], deleted: [], untracked: [],
              ...(location.hash === '#sync' ? {head_branch:'main', head_oid:'a'.repeat(40), sync_state:location.search.slice(1)} : {}) };
            case 'set_profile_avatar':
              window.mockAvatars = args.filePath
                ? [{
                    user_pubkey_hash: members[0].user_pubkey_hash,
                    mime: 'image/png',
                    width: 64,
                    height: 64,
                    data_url: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=',
                  }]
                : [];
              return window.mockAvatars[0] || null;
            case 'list_member_avatars':
              return structuredClone(window.mockAvatars || []);
            case 'list_member_activity':
              return members.map((m, idx) => ({
                user_pubkey_hash: m.user_pubkey_hash,
                last_verified_event_unix: idx === 0 ? 1767268800 : null,
                active_p2p_peer: false,
              }));
            case 'pick_attachment_file_dialog':
              return 'C:\\Temp\\sample.png';
            case 'send_attachment': {
              const isSpoof = String(args.filePath || '').includes('spoof');
              const att = {
                attachment_id: isSpoof ? '22222222-2222-2222-2222-222222222222' : '11111111-1111-1111-1111-111111111111',
                display_name: isSpoof ? 'spoof.png' : 'sample.png',
                byte_len: isSpoof ? 72 : 68,
                mime: isSpoof ? 'application/octet-stream' : 'image/png',
                previewable: !isSpoof,
              };
              window.attachmentMsgs ??= [];
              window.attachmentMsgs.push({
                ...chat,
                kind: 'attachment_message',
                message: args.caption || '',
                message_id: String(window.attachmentMsgs.length + 10).padStart(64, 'b'),
                can_edit: false,
                can_retract: false,
                can_moderate: false,
                attachments: [att],
              });
              return { seq: window.attachmentMsgs.length + 1, attachments: [att] };
            }
            case 'get_attachment_preview': {
              if (args.attachmentId === '22222222-2222-2222-2222-222222222222') {
                return {
                  attachment_id: args.attachmentId,
                  display_name: 'spoof.png',
                  mime: 'application/octet-stream',
                  byte_len: 72,
                  previewable: false,
                  data_url: null,
                };
              }
              return {
                attachment_id: args.attachmentId,
                display_name: 'sample.png',
                mime: 'image/png',
                byte_len: 68,
                previewable: true,
                data_url: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=',
              };
            }
            case 'save_attachment':
              return {
                attachment_id: args.attachmentId,
                display_name: 'sample.png',
                byte_len: 68,
                path: 'C:\\Temp\\saved-sample.png',
              };
            case 'list_private_channels':
              return structuredClone(channels.filter(item => item.is_private).map(item => ({
                id: item.id,
                title: item.name,
                topic: item.details?.topic || '',
                channel_epoch: item.channel_epoch ?? 0,
                history_policy: item.private_history_policy || 'from_join',
                member_hashes: item.private_members || [],
                can_send: Boolean(item.private_can_send),
                is_admin: members[0].role === 'Admin',
                message_count: item.message_count || 0,
              })));
            case 'create_private_channel': {
              const id = 'priv-gizli-tasarim';
              const pch = {
                id,
                name: args.title,
                details: { topic: args.topic || '', category: '', position: 65535 },
                archived: false,
                message_count: 0,
                resume: {},
                unread: 0,
                is_default: false,
                is_private: true,
                channel_epoch: 0,
                private_members: [...(args.memberHashes || [])],
                private_history_policy: args.historyPolicy || 'from_join',
                private_can_send: true,
              };
              channels.push(pch);
              return {
                id,
                title: pch.name,
                topic: pch.details.topic,
                channel_epoch: 0,
                history_policy: pch.private_history_policy,
                member_hashes: pch.private_members,
                can_send: true,
                is_admin: true,
                message_count: 0,
              };
            }
            case 'update_private_channel_members': {
              const pch = channels.find(item => item.id === args.channelId);
              if (!pch) throw Error('missing private channel');
              pch.channel_epoch = (pch.channel_epoch ?? 0) + 1;
              if (args.title) pch.name = args.title;
              if (typeof args.topic === 'string') pch.details = { ...(pch.details || {}), topic: args.topic };
              pch.private_members = [...(args.memberHashes || [])];
              return {
                id: pch.id,
                title: pch.name,
                topic: pch.details?.topic || '',
                channel_epoch: pch.channel_epoch,
                history_policy: pch.private_history_policy || 'from_join',
                member_hashes: pch.private_members,
                can_send: true,
                is_admin: true,
                message_count: pch.message_count || 0,
              };
            }
            case 'list_invite_grants': {
              const admin = location.search !== '?member';
              return { is_admin: admin, grants: window.inviteGrants || [], audit: window.inviteAudit || [] };
            }
            case 'create_invite_grant': {
              const g = {
                invite_id: '11111111-2222-3333-4444-555555555555',
                grant_code: 'nginv1:mock',
                role: args.role,
                audience_pubkey_hash: args.audienceInviteJson ? 'b'.repeat(64) : null,
                created_at_unix: 1700000000,
                expires_at_unix: 1700000000 + args.ttlHours * 3600,
                max_uses: args.maxUses,
                used_count: 0,
                note: args.note || '',
                status: 'active',
                issuer_pubkey_hash: 'a'.repeat(64)
              };
              window.inviteGrants = [g, ...(window.inviteGrants || [])];
              window.inviteAudit = [
                { seq: 1, epoch: 0, timestamp_unix: 1700000000, invite_id: g.invite_id, action: 'issued', actor_pubkey_hash: 'a'.repeat(64), detail: g.note },
                ...(window.inviteAudit || [])
              ];
              return g;
            }
            case 'revoke_invite_grant': {
              window.inviteGrants = (window.inviteGrants || []).map(g => g.invite_id === args.inviteId ? { ...g, status: 'revoked' } : g);
              window.inviteAudit = [
                { seq: 2, epoch: 0, timestamp_unix: 1700000020, invite_id: args.inviteId, action: 'revoked', actor_pubkey_hash: 'a'.repeat(64), detail: args.reason },
                ...(window.inviteAudit || [])
              ];
              return 2;
            }
            case 'read_mcp_audit': return location.hash==='#access' ? [
              {seq:1,agent_id:'antigravity',repo_id:'test',action:'old_action',timestamp_unix:100},
              {seq:4,agent_id:'antigravity',repo_id:'test',action:'repo_status',timestamp_unix:200,decision:'allowed'},
              {seq:5,agent_id:'antigravity',repo_id:'other',action:'other_project',timestamp_unix:300},
              {seq:6,agent_id:'other',repo_id:'test',action:'other_agent',timestamp_unix:400},
              {seq:7,agent_id:'antigravity',repo_id:null,action:'null_project',timestamp_unix:500}
            ]:[];
            case 'list_mcp_grants': return mcpGrant ? [{ agent_id: 'antigravity', grants: [mcpGrant] }] : [];
            case 'set_mcp_grant':
              if (args.agentId !== 'antigravity' || args.repoId !== 'test' || args.tier !== 'project-full') {
                throw Error('Unexpected MCP grant');
              }
              mcpGrant = { repo_id: args.repoId, tier: args.tier };
              return null;
            case 'revoke_mcp_grant':
              if (args.agentId !== 'antigravity' || args.repoId !== 'test') throw Error('Unexpected MCP revoke');
              mcpGrant = undefined;
              return null;
            case 'set_member_role': {
              if (window.failChange) throw Error('Erişim güncellenemedi.');
              if (args.pubkeyHashHex !== members[1].user_pubkey_hash) throw Error('Unexpected target');
              members[1].role = args.role;
              members[1].last_role_change_epoch = ++repo.epoch;
              return repo.epoch;
            }
            default: return [];
          }
        } },
      };
    });
    const page = await context.newPage();
    page.setDefaultTimeout(6000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const url = 'http://127.0.0.1:' + server.address().port;
    if (process.env.NG_TEST_FRAMING === '1') {
      const checkFraming = async (label, { minInset = 4 } = {}) => {
        await page.waitForTimeout(80);
        const issues = await page.evaluate(({ minInset }) => {
          const out = [];
          const visible = el => {
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
            const r = el.getBoundingClientRect();
            return r.width > 1 && r.height > 1;
          };
          const desc = el => {
            const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).slice(0, 3).join('.') : '';
            return `${el.tagName.toLowerCase()}${cls ? '.' + cls : ''}`;
          };
          const structural = new Set([
            'card-header', 'card-body', 'commit-list',
            'modal-header', 'modal-body', 'modal-footer',
            'onboarding-hero', 'onboarding-step',
            'zt-popover-header', 'zt-popover-body', 'zt-popover-footer',
            'palette-input-row', 'palette-results', 'palette-footer',
            'profile-editor',
          ]);
          const boxes = document.querySelectorAll(
            '.card, .modal-dialog, .onboarding-card, .work-card, .chat-attachment-card, .chat-commit-card, .chat-review-card, .chat-composer, .member-row, .settings-mode-card, .approval-action-card, .zt-popover, .ai-context-preview, .ai-reply-box, .private-member-list, .audit-table-wrap, .status-banner'
          );
          for (const box of boxes) {
            if (!visible(box)) continue;
            if (box.tagName === 'DETAILS' && !box.open) {
              const body = box.querySelector(':scope > .card-body');
              if (body && visible(body)) out.push({ kind: 'CLOSED_DETAILS_BODY_VISIBLE', box: desc(box) });
              continue;
            }
            const st = getComputedStyle(box);
            const r = box.getBoundingClientRect();
            const bl = parseFloat(st.borderLeftWidth) || 0;
            const br = parseFloat(st.borderRightWidth) || 0;
            const bt = parseFloat(st.borderTopWidth) || 0;
            const bb = parseFloat(st.borderBottomWidth) || 0;
            const innerL = r.left + bl;
            const innerR = r.right - br;
            const innerT = r.top + bt;
            const innerB = r.bottom - bb;
            const isTableWrap = box.classList.contains('audit-table-wrap');
            for (const ch of box.children) {
              if (!visible(ch)) continue;
              const cr = ch.getBoundingClientRect();
              if (!isTableWrap && (cr.left < innerL - 1 || cr.right > innerR + 1 || cr.top < innerT - 1 || cr.bottom > innerB + 1)) {
                out.push({ kind: 'OVERFLOW_PARENT', box: desc(box), child: desc(ch), dl: Math.round(cr.left - innerL), dr: Math.round(innerR - cr.right), dt: Math.round(cr.top - innerT), db: Math.round(innerB - cr.bottom) });
                continue;
              }
              if (isTableWrap || [...ch.classList].some(c => structural.has(c))) continue;
              const dl = Math.round(cr.left - innerL);
              const dr = Math.round(innerR - cr.right);
              const dt = Math.round(cr.top - innerT);
              const db = Math.round(innerB - cr.bottom);
              if (dl < minInset || dr < minInset || dt < minInset || db < minInset) {
                out.push({ kind: 'FLUSH_TO_BORDER', box: desc(box), child: desc(ch), gaps: { l: dl, r: dr, t: dt, b: db } });
              }
            }
            if (box.scrollWidth > box.clientWidth + 2 && st.overflowX !== 'auto' && st.overflowX !== 'scroll') {
              out.push({ kind: 'CLIPPED_X', box: desc(box), sw: box.scrollWidth, cw: box.clientWidth });
            }
          }
          if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
            out.push({ kind: 'DOC_OVERFLOW_X', sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth });
          }
          return out;
        }, { minInset });
        assert.deepEqual(issues, [], `Framing issues on ${label}: ${JSON.stringify(issues)}`);
      };
      const shotDir = process.env.NG_FRAMING_SHOTS || '';
      const maybeShot = async name => {
        if (shotDir) await page.screenshot({ path: path.join(shotDir, `${name}.png`), fullPage: false });
      };
      const checkCardPadding = async selector => {
        const res = await page.locator(selector).evaluate(card => {
          const head = card.querySelector(':scope > .card-header');
          const body = card.querySelector(':scope > .card-body');
          const cr = card.getBoundingClientRect();
          const st = getComputedStyle(card);
          const br = body.getBoundingClientRect();
          const bst = getComputedStyle(body);
          const innerL = cr.left + (parseFloat(st.borderLeftWidth) || 0);
          const innerR = cr.right - (parseFloat(st.borderRightWidth) || 0);
          const child = body.firstElementChild?.getBoundingClientRect();
          return {
            hasHead: Boolean(head),
            hasBody: Boolean(body),
            padL: parseFloat(bst.paddingLeft) || 0,
            padR: parseFloat(bst.paddingRight) || 0,
            childGapL: child ? Math.round(child.left - innerL) : -1,
            childGapR: child ? Math.round(innerR - child.right) : -1,
            bodyW: Math.round(br.width),
          };
        });
        assert(res.hasHead && res.hasBody, `${selector} must use .card-header and .card-body`);
        assert(res.padL >= 12 && res.padR >= 12, `${selector} body padding too small: ${JSON.stringify(res)}`);
        assert(res.childGapL >= 12 && res.childGapR >= 12, `${selector} child too close to border: ${JSON.stringify(res)}`);
      };

      for (const [w, h] of [[800, 600], [1040, 680]]) {
        await page.setViewportSize({ width: w, height: h });
        await page.goto(url + '/?first');
        await page.locator('.onboarding-card').waitFor();
        await checkFraming(`onboarding@${w}x${h}`);
        if (w === 1040) await maybeShot('framing-onboarding-light');

        await page.goto(url + '/?empty');
        await page.locator('.onboarding-card').waitFor();
        await checkFraming(`noproject@${w}x${h}`);
        if (w === 1040) await maybeShot('framing-noproject-light');

        await page.goto(url + '/#prefs');
        await page.locator('.chat-composer textarea').waitFor();
        await checkFraming(`chat@${w}x${h}`);

        await page.getByRole('button', { name: 'Ayarlar', exact: true }).click();
        await page.locator('.preferences').waitFor();

        for (const theme of ['light', 'dark']) {
          await page.locator('button[data-category="appearance"]').click();
          await page.locator(`.theme-option[data-choice="${theme}"]`).click();
          await checkFraming(`appearance:${theme}@${w}x${h}`);
          await checkCardPadding('.prefs-card');
          if (w === 1040) {
            await page.locator('.prefs-card').scrollIntoViewIfNeeded();
            await maybeShot(`framing-appearance-${theme}`);
          }
          if (w === 1040 && theme === 'light') {
            const scInput = page.locator('#shortcut-focus_composer');
            await scInput.fill('Ctrlk');
            await page.locator('[data-save-shortcut="focus_composer"]').click();
            await page.locator('#shortcut-status').getByText('Geçersiz kısayol bileşimi.').waitFor();
            await scInput.fill('Ctrl+K');
            await page.locator('[data-save-shortcut="focus_composer"]').click();
            await page.locator('#shortcut-status').getByText(/sistem tarafından ayrılmıştır/).waitFor();
            await scInput.fill('Alt+M');
            await page.locator('[data-save-shortcut="focus_composer"]').click();
            await page.locator('#shortcut-status').getByText(/Alt\+M/).waitFor();
          }

          await page.locator('button[data-category="profile"]').click();
          await checkFraming(`profile:${theme}@${w}x${h}`);
          await checkCardPadding('.avatar-card');
          if (w === 1040 && theme === 'light') {
            await page.locator('.avatar-card').scrollIntoViewIfNeeded();
            await maybeShot('framing-profile-light');
          }

          await page.locator('button[data-category="mcp"]').click();
          await checkFraming(`mcp-closed:${theme}@${w}x${h}`);
          await page.locator('details.card > summary').first().click();
          await checkFraming(`mcp-open:${theme}@${w}x${h}`);
          if (w === 1040 && theme === 'light') await maybeShot('framing-mcp-light');
          await page.locator('details.card > summary').first().click();

          await page.locator('button[data-category="people"]').click();
          await checkFraming(`people:${theme}@${w}x${h}`);

          await page.locator('button[data-category="security"]').click();
          await page.locator('.advanced-security > summary').first().click();
          await checkFraming(`security:${theme}@${w}x${h}`);

          await page.locator('button[data-category="vault"]').click();
          await checkFraming(`vault:${theme}@${w}x${h}`);

          await page.locator('button[data-category="p2p"]').click();
          await checkFraming(`p2p:${theme}@${w}x${h}`);
        }
      }
      assert.deepEqual(errors, []);
      console.log('PASS app-wide framing checks (800x600 & 1040x680, light & dark, shortcut validation)');
      return;
    }
    if(process.env.NG_TEST_PREFS_AVATAR==='1'){
      await page.setViewportSize({width:1024,height:680});
      await page.goto(url+'/#prefs');
      await page.locator('.chat-composer textarea').waitFor();
      // Favorite #genel via channel menu and confirm persistence after reload.
      await page.locator('[data-nav-key="channel-menu:genel"]').click();
      await page.getByRole('button',{name:'Favorilere ekle',exact:true}).click();
      await page.getByText('Favori kanallar').waitFor();
      // Open members inspector -> click self -> verify honest activity (zero green Online/Çevrimiçi).
      await page.getByRole('button',{name:'Üyeler',exact:true}).click();
      await page.locator('.person-row').first().click();
      await page.getByText(/Son etkinlik:/).waitFor();
      assert.doesNotMatch(await page.textContent('body'),/Çevrimiçi|Online/);
      await page.keyboard.press('Escape');
      // Settings -> Profile: upload raster avatar.
      await page.getByRole('button',{name:'Ayarlar',exact:true}).click();
      await page.locator('#avatar-file-path').fill('C:\\Temp\\avatar.png');
      await page.getByRole('button',{name:'Avatarı yükle',exact:true}).click();
      await page.getByText('Avatar güncellendi.').waitFor();
      await page.locator('.avatar-card img.person-avatar-img').waitFor();
      // Settings -> Appearance: reject reserved Ctrl+K/Ctrl+F, save valid Alt+M.
      await page.locator('button[data-category="appearance"]').click();
      const scInput=page.locator('#shortcut-focus_composer');
      await scInput.fill('Ctrl+K');
      await page.locator('[data-save-shortcut="focus_composer"]').click();
      await page.locator('#shortcut-status').getByText(/sistem tarafından ayrılmıştır/).waitFor();
      await scInput.fill('Ctrl+F');
      await page.locator('[data-save-shortcut="focus_composer"]').click();
      await page.locator('#shortcut-status').getByText(/sistem tarafından ayrılmıştır/).waitFor();
      await scInput.fill('Alt+M');
      await page.locator('[data-save-shortcut="focus_composer"]').click();
      await page.locator('#shortcut-status').getByText(/Alt\+M/).waitFor();
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth),false,'unexpected horizontal overflow at 1024x680');
      // Reload persists both favorite channel and custom shortcut.
      await page.reload();
      await page.locator('.chat-composer textarea').waitFor();
      await page.getByText('Favori kanallar').waitFor();
      await page.getByRole('button',{name:'Ayarlar',exact:true}).click();
      await page.locator('button[data-category="appearance"]').click();
      assert.equal(await page.locator('#shortcut-focus_composer').inputValue(),'Alt+M');
      assert.deepEqual(errors,[]);
      console.log('PASS favorite persistence, honest activity, avatar render, shortcut conflict check and no overflow');
      return;
    }
    if(process.env.NG_TEST_ATTACHMENTS==='1'){
      await page.setViewportSize({width:1024,height:680});
      await page.goto(url+'/#attachments');
      await page.locator('.chat-composer textarea').waitFor();
      await page.locator('[data-action="attach-file"]').click();
      const modal=page.getByRole('dialog');
      await modal.locator('#attachment-file-path').fill('C:\\Temp\\sample.png');
      await modal.locator('#attachment-caption').fill('Ekran goruntusu');
      await modal.getByRole('button',{name:'Şifreleyip gönder',exact:true}).click();
      const pngCard=page.locator('[data-attachment-id="11111111-1111-1111-1111-111111111111"]');
      await pngCard.locator('img.chat-attachment-img').waitFor();
      await page.locator('[data-action="attach-file"]').click();
      const modal2=page.getByRole('dialog');
      await modal2.locator('#attachment-file-path').fill('C:\\Temp\\spoof.png');
      await modal2.getByRole('button',{name:'Şifreleyip gönder',exact:true}).click();
      const svgCard=page.locator('[data-attachment-id="22222222-2222-2222-2222-222222222222"]');
      await svgCard.getByText('Önizleme güvenlik nedeniyle kapalı').waitFor();
      assert.equal(await svgCard.locator('img').count(),0,'spoofed SVG must never render inline img');
      await pngCard.locator('[data-action="save-attachment"]').click();
      await page.getByText('Dosya kaydedildi.').waitFor();
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth),false,'unexpected horizontal overflow at 1024x680');
      await page.goto(url+'/?reader#attachments');
      await page.locator('.chat-composer textarea').waitFor();
      assert.equal(await page.locator('[data-action="attach-file"]').isVisible(),false);
      assert.deepEqual(errors,[]);
      console.log('PASS encrypted attachment PNG preview, SVG block, safe save, no overflow and read-only gating');
      return;
    }
    if(process.env.NG_TEST_PRIVATE_CHANNELS==='1'){
      await page.setViewportSize({width:1024,height:680});
      await page.goto(url+'/#private');
      await page.locator('.chat-composer textarea').waitFor();
      await page.locator('[data-nav-key="new-private-channel"]').click();
      const createModal=page.getByRole('dialog');
      await createModal.locator('#priv-ch-title').fill('Gizli Tasarım');
      await createModal.locator('#priv-ch-topic').fill('Sadece çekirdek ekip');
      await createModal.getByRole('button',{name:'Özel kanalı oluştur',exact:true}).click();
      await page.getByText('Özel kanal · Epoch 0').waitFor();
      await page.locator('.chat-composer textarea').fill('Gizli mesaj test');
      await page.locator('.chat-composer button[type="submit"]').click();
      await page.getByText('Gizli mesaj test').waitFor();
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth),false,'unexpected horizontal overflow at 1024x680');
      await page.locator('[data-action="private-channel-members"]').click();
      const membersModal=page.getByRole('dialog');
      await membersModal.getByRole('button',{name:'Üyeleri ve anahtarı yenile',exact:true}).click();
      await page.getByText('Özel kanal · Epoch 1').waitFor();
      await page.goto(url+'/?member#private');
      await page.locator('.chat-composer textarea').waitFor();
      assert.equal(await page.locator('[data-nav-key="new-private-channel"]').count(),0);
      assert.deepEqual(errors,[]);
      console.log('PASS private channel create, epoch 0 send, key rotation to epoch 1, no overflow and non-admin gating');
      return;
    }
    if(process.env.NG_TEST_INVITES==='1'){
      await page.setViewportSize({width:1024,height:680});
      await page.goto(url+'/#invites');
      await page.locator('.chat-composer textarea').waitFor();
      await page.getByRole('button',{name:'Davet et',exact:true}).click();
      await page.locator('.invite-grants-card').waitFor();
      await page.locator('#grant-note-input').fill('QA Davet');
      await page.getByRole('button',{name:'Süreli davet oluştur',exact:true}).press('Enter');
      const row=page.locator('.invite-grants-card').getByRole('row').filter({hasText:'QA Davet'});
      await row.getByText('Etkin').waitFor();
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth),false,'unexpected horizontal overflow at 1024x680');
      await row.getByRole('button',{name:'İptal et',exact:true}).press('Enter');
      await row.getByText('İptal edildi').waitFor();
      await page.locator('.invite-audit-details summary').click();
      await page.locator('.invite-audit-details').getByText(/İptal edildi/).waitFor();
      await page.goto(url+'/?member#invites');
      await page.locator('.chat-composer textarea').waitFor();
      assert.equal(await page.getByRole('button',{name:'Süreli davet oluştur',exact:true}).count(),0);
      assert.deepEqual(errors,[]);
      console.log('PASS expiring invites create, audit, revoke, no overflow and non-admin gating');
      return;
    }
    if(process.env.NG_TEST_ACCESS==='1'){
      await page.setViewportSize({width:1024,height:680});
      await page.goto(url+'/#access');
      await page.locator('.chat-composer textarea').waitFor();
      await page.getByRole('button',{name:'Ayarlar',exact:true}).click();
      await page.locator('button[data-category=mcp]').click();
      const area=page.locator('.mcp-permissions');
      await page.locator('.client-entry').filter({has:page.getByRole('heading',{name:'Antigravity',exact:true})}).getByRole('button',{name:'İzinleri incele'}).click();
      await page.getByLabel('Erişim düzeyi',{exact:true}).selectOption('project-full');
      await area.getByRole('button',{name:'İzni Kaydet'}).press('Enter');
      await page.getByRole('dialog').getByRole('button',{name:'Tam proje erişimi ver'}).press('Enter');
      const row=area.getByRole('row').filter({hasText:'antigravity'});
      await row.getByText(/repo_status/).waitFor();
      assert.doesNotMatch(await row.textContent(),/old_action|other_project|other_agent|null_project/);
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth),false,'unexpected horizontal overflow at 1024x680');
      await row.getByRole('button',{name:'Erişimi kaldır'}).press('Enter');
      await row.waitFor({state:'hidden'});
      assert.deepEqual(errors,[]);console.log('PASS latest audit scoped by project and agent, explicit full grant and revoke');return;
    }
    if(process.env.NG_TEST_WORK==='1'){
      for(const variant of ['reader','author']){
        await page.goto(url+'/?'+variant+'#work');
        await page.locator('[data-nav-key="Ekip işleri"]').press('Enter');
        const modal=page.getByRole('dialog');
        await modal.getByText('Henüz iş kartı yok.').waitFor();
        const input=modal.getByRole('textbox',{name:'İş başlığı'});
        if(variant==='reader'){assert.equal(await input.count(),0);continue;}
        await input.fill('Fix spacing');
        await modal.locator('form select').first().selectOption({index:1});
        await modal.locator('form select').last().selectOption({index:1});
        await modal.getByRole('button',{name:'Kart oluştur'}).press('Enter');
        await modal.getByText('Fix spacing').waitFor();
        await modal.getByText('#aaaaaaaa').waitFor();
        await modal.locator('article select').selectOption('doing');
        await page.waitForFunction(()=>window.cards[0].status==='doing');
        assert.equal(await page.evaluate(()=>window.cards[0].draft.member),'a'.repeat(64));
      }
      assert.deepEqual(errors,[]);
      console.log('PASS linked card, member assignment, status and read-only view');return;
    }
    if(process.env.NG_TEST_REVIEWS==='1'){
      for(const variant of ['reader','author']){
        await page.goto(url+'/?'+variant+'#review');
        await page.locator('[data-nav-key="İncelemeler"]').press('Enter');
        const modal=page.getByRole('dialog');
        await modal.getByText('check this').waitFor();
        await modal.getByText('work.txt:2-3').waitFor();
        const resolve=modal.getByRole('button',{name:'Çözüldü olarak işaretle'});
        if(variant==='reader'){assert.equal(await resolve.count(),0);continue;}
        await resolve.press('Enter');
        await modal.getByRole('button',{name:'Yeniden aç'}).press('Enter');
        await resolve.waitFor();
        assert.equal(await page.evaluate(()=>window.done),false);
      }
      assert.deepEqual(errors,[]);
      console.log('PASS review links, author resolve/reopen and reader restrictions');
      return;
    }
    if(process.env.NG_TEST_BRANCHES==='1'){
      await page.setViewportSize({width:1024,height:680});
      const open=async()=>{
        await page.locator('.nav-item').filter({hasText:/^(Dosyalar|Files|Dateien|Fichiers|Archivos|檔案|文件|ファイル|파일)$/}).click();
        await page.locator('.open-branches').press('Enter');
        await page.locator('.branch-panel').waitFor();
      };
      const panel=page.locator('.branch-panel');
      for(const variant of ['reader','dirty','switch','create']){
        await page.goto(url+'/?'+variant+'#branches');
        await open();
        await panel.getByRole('button',{name:'Karşılaştır'}).press('Enter');
        await panel.getByText('a'.repeat(40)+'..'+'b'.repeat(40)).waitFor();
        if(['dirty','reader'].includes(variant)){
          assert.ok(await panel.getByRole('button',{name:'Dal değiştir'}).isDisabled());
          assert.ok(await panel.locator('input').isDisabled());
          continue;
        }
        if(variant==='switch') await panel.getByRole('button',{name:'Dal değiştir'}).press('Enter');
        else {await panel.locator('input').fill('demo');await panel.locator('input').press('Enter');}
        await page.waitForFunction(()=>window.branchArgs);
        assert.deepEqual(await page.evaluate(()=>window.branchArgs),{repoId:'test',current:'main',expectedHead:'a'.repeat(40),
          target:variant==='switch'?'feature':'demo',expectedTip:variant==='switch'?'b'.repeat(40):null});
      }
      for (const lang of ['tr','en','de','fr','es','zh-Hant','zh-Hans','ja','ko']) {
        for (const theme of ['dark','light']) {
          await page.evaluate(([lang,theme])=>{
            localStorage.setItem('netground.language',lang);
            localStorage.setItem('netground.theme',theme);
          },[lang,theme]);
          await page.reload();
          await open();
          for(const el of [panel,page.locator('[data-sync-state]'),page.locator('.open-branches').locator('..')])
            assert.ok(await el.evaluate(e=>e.scrollWidth<=e.clientWidth+1),lang+theme);
        }
      }
      assert.deepEqual(errors,[]);
      console.log('PASS compare, switch, create, dirty and read-only guards, 18 locale/theme views');
      return;
    }
    if (process.env.NG_TEST_SYNC_STATES === '1') {
      for (const state of ['pending','incoming','diverged','blocked','unknown','shared']) {
        await page.goto(url+'/?'+state+'#sync');
        await page.locator('[data-nav-key="Dosyalar"]').click();
        const hint = page.locator('[data-sync-state="'+state+'"]');
        await hint.waitFor({timeout:3500});
        assert.ok(await hint.evaluate(el => el.scrollWidth<=el.clientWidth+1));
        if (['blocked','diverged','unknown'].includes(state)) {
          await hint.getByRole('button',{name:'Yeniden dene'}).press('Enter');
          await page.waitForFunction(()=>window.calls.includes('fetch_repo'));
          assert.equal(await page.evaluate(()=>window.calls.some(c=>['pull_repo','publish_saved_changes'].includes(c))),false);
        }
      }
      assert.deepEqual(errors,[]);
      console.log('PASS six states, safe keyboard retry without checkout or publication');
      return;
    }
    if (process.env.NG_TEST_FIRST_MENTION === '1') {
      await page.goto(url+'/?first-mention');
      await page.locator('#p2p-create-name').fill('Atlas');
      await page.locator('#p2p-create-path').fill('C:/Atlas');
      await page.getByRole('button',{name:'Projeyi oluştur',exact:true}).click();
      await page.locator('.chat-composer textarea').waitFor();
      const calls=await page.evaluate(()=>window.calls);
      assert.ok(calls.indexOf('exchange_member_profile')>=0 &&
        calls.indexOf('exchange_member_profile')<calls.indexOf('get_overview',calls.indexOf('init_repo_p2p')),calls.join(','));
      await page.locator('.chat-composer textarea').fill('@ece');
      await page.locator('.chat-suggestions button').filter({hasText:'@ece_test'}).waitFor();
      assert.deepEqual(errors,[]);
      console.log('PASS first project profile request before exposing chat and mention selection');
      return;
    }
    if (process.env.NG_TEST_CHAT_SEARCH === '1') {
      await page.goto(url+'/?search');
      const box=page.locator('.chat-composer textarea');
      await box.fill('@den');
      await page.locator('.chat-suggestions button').first().click();
      await box.press('Enter');
      await page.waitForFunction(()=>window.sentArgs);
      assert.deepEqual(await page.evaluate(()=>window.sentArgs.mentions),['b'.repeat(64)]);
      await page.locator('[data-chat-mute]').click();
      assert.equal(await page.locator('[data-chat-mute]').getAttribute('aria-pressed'),'true');
      await page.locator('[data-chat-dnd]').click();
      await page.reload();
      await page.locator('[data-chat-dnd][aria-pressed="true"]').waitFor();
      await page.locator('[data-chat-mute][aria-pressed="true"]').waitFor();
      await page.evaluate(()=>window.emitSignal('SocialEventAppended',1));
      await page.waitForFunction(()=>window.calls.includes('fetch_repo'));
      assert.equal(await page.locator('.toast').filter({hasText:'ekip mesajı'}).count(),0);
      await page.locator('[data-chat-dnd]').click();
      await page.evaluate(()=>{window.calls=[];window.unread=1;window.emitSignal('SocialEventAppended',2)});
      await page.waitForFunction(()=>window.calls.includes('fetch_repo') && window.calls.includes('list_channels'));
      assert.equal(await page.locator('.toast').filter({hasText:'ekip mesajı'}).count(),0);
      await page.evaluate(()=>window.emitSignal('EpochUpdated',3));
      await page.locator('.toast').filter({hasText:'ekip üyeliği'}).first().waitFor();
      await page.waitForTimeout(500);
      await box.press('Control+f');
      const dialog=page.locator('.chat-search');
      await dialog.locator('input[type=search]').fill('日本');
      const matches=dialog.locator('.chat-hit');
      await matches.first().waitFor();
      assert.equal(await matches.count(),1);
      await dialog.locator('select').first().selectOption('genel');
      await dialog.locator('select').last().selectOption('b'.repeat(64));
      await dialog.locator('input[type=date]').fill('2025-01-01');
      assert.equal(await matches.count(),0);
      await dialog.locator('input[type=date]').fill('2026-01-01');
      await matches.first().click();
      await page.waitForFunction(()=>document.activeElement.dataset.messageId === 'c'.repeat(64));
      await page.keyboard.press('Control+f');
      await matches.first().waitFor();
      await page.evaluate(()=>window.revoked=true);
      await matches.first().click();
      await page.waitForFunction(()=>!document.querySelector('.chat-hit'));
      assert.deepEqual(errors,[]);
      await page.goto(url+'/?cursor');
      await page.getByRole('button',{name:'Son okunan mesaja git'}).click();
      await page.waitForFunction(()=>document.activeElement.dataset.messageId === 'c'.repeat(64));
      await page.setViewportSize({width:1024,height:680});
      for (const lang of ['tr','en','de','fr','es','zh-Hant','zh-Hans','ja','ko']) {
        for (const theme of ['dark','light']) {
          await page.evaluate(([lang,theme])=>{
            localStorage.setItem('netground.language',lang);
            localStorage.setItem('netground.theme',theme);
          },[lang,theme]);
          await page.reload();
          await box.press('Control+f');
          await matches.first().waitFor();
          assert.ok(await dialog.evaluate(el=>el.scrollWidth<=el.clientWidth+1),lang+theme);
          await page.keyboard.press('Escape');
          await dialog.waitFor({state:'detached'});
        }
      }
      assert.deepEqual(errors,[]);
      console.log('PASS last read, 18 locale/theme search layouts, mute, security notice');
      console.log('PASS mentions, channel mute, DND, Ctrl+F, Unicode, author/date/channel, jump and access recheck');
      return;
    }
    if (process.env.NG_TEST_CONVERSATION === '1') {
      await page.goto(url+'/?draft');
      const box=page.locator('.chat-composer textarea');
      const other=page.locator('[data-nav-key="channel:duyurular"]');
      await other.locator('.nav-badge').getByText('3').or(other.locator('.nav-badge')).first().waitFor();
      await page.getByRole('button',{name:'Yanıtla',exact:true}).click();
      await box.fill('Taslak 日本');
      await page.waitForFunction(()=>window.lastResume?.value.draft==='Taslak 日本');
      await other.click();
      await page.waitForFunction(()=>document.querySelector('.chat-composer textarea')?.placeholder.includes('duyurular'));
      assert.equal(await box.inputValue(),'');
      await box.fill('ikinci');
      await page.waitForFunction(()=>window.lastResume?.value.draft==='ikinci');
      await page.reload();
      await page.waitForFunction(()=>document.querySelector('.chat-composer textarea')?.value==='Taslak 日本');
      await page.locator('.chat-context:visible').waitFor();
      await box.press('Escape');
      await box.press('Enter');
      await page.waitForFunction(()=>JSON.parse(sessionStorage.getItem('mock.genel')).draft==='');
      await page.locator('[data-nav-key="channel:genel"] .nav-badge').filter({hasText:'Taslak'}).waitFor({state:'detached',timeout:3000});
      await page.reload();
      await page.locator('.chat-msg').waitFor();
      assert.equal(await box.inputValue(),'');
      assert.deepEqual(errors,[]);
      console.log('PASS unread badge, channel isolation, draft/reply restart and clear after send');
      return;
    }
    if (process.env.NG_TEST_MESSAGE_ACTIONS === '1') {
      await page.goto(url);
      const button = name => page.getByRole('button', { name, exact: true }).first();
      const composer = page.getByRole('textbox', { name: 'Mesaj metni' });
      await button('Mesajı sabitle').click({timeout:4000});
      await page.locator('.chat-pins summary').click();
      await page.locator('.chat-pins button').click();
      assert.equal(await page.evaluate(()=>document.activeElement.dataset.messageId),'c'.repeat(64));
      await page.locator('.chat-picker summary').first().click();
      await button('Beğen').click();
      assert.equal(await button('Beğen 1').getAttribute('aria-pressed'),'true');
      await button('Beğen 1').click();
      await button('Beğen 1').waitFor({state:'detached'});
      await composer.fill('cevap');
      await button('Yanıtla').click();
      await composer.press('Escape');
      assert.equal(await composer.inputValue(), 'cevap');
      assert.equal(await page.locator('.chat-context:visible').count(),0);
      await button('Yanıtla').click();
      await composer.press('Enter');
      await page.locator('.chat-reply-link').click();
      assert.equal(await page.evaluate(()=>document.activeElement.dataset.messageId),'c'.repeat(64));
      assert.equal(await composer.inputValue(), '');
      assert.equal(await page.locator('.chat-context:visible').count(),0);
      await button('Mesajı gizle').click();
      await page.getByText('Kaynak mesaj kullanılamıyor.').waitFor();
      assert.equal(await page.locator('.chat-reply-link, .chat-pins').count(),0);
      assert.deepEqual(errors,[]);
      await page.goto(url + '/?actions');
      await button('Mesajı düzenle').click();
      const edit = page.locator('.modal-body textarea');
      await edit.fill('yeni içerik');
      await button('Kaydet').click();
      await page.getByText('yeni içerik',{exact:true}).waitFor();
      await button('Mesajı geri çek').click();
      await page.keyboard.press('Escape');
      await page.getByText('yeni içerik',{exact:true}).waitFor();
      await button('Mesajı geri çek').click();
      await page.locator('.modal-body button.btn-primary').click();
      await page.getByText('Bu mesaj geri çekildi.').waitFor();
      assert.equal(await button('Yanıtla').count(),0);
      assert.deepEqual(errors,[]);
      await page.goto(url + '/?reader');
      await composer.waitFor();
      assert.ok(await composer.isDisabled());
      assert.equal(await button('Yanıtla').count(),0);
      await page.goto(url + '/?actions');
      await page.setViewportSize({width:1024,height:680});
      for (const lang of ['tr','en','de','fr','es','zh-Hant','zh-Hans','ja','ko']) {
        for (const theme of ['dark','light']) {
          await page.evaluate(([lang,theme])=>{
            localStorage.setItem('netground.language',lang);
            localStorage.setItem('netground.theme',theme);
          },[lang,theme]);
          await page.reload();
          const meta=page.locator('.chat-msg-meta').first();
          await meta.waitFor();
          const marks = page.locator('.chat-marks').first();
          await marks.locator('summary').click();
          assert.equal(await marks.locator('.chat-picker svg').count(),4);
          assert.ok(await marks.evaluate(el => el.scrollWidth<=el.clientWidth+1),lang+theme);
          assert.ok(await meta.evaluate(el=>el.scrollWidth<=el.clientWidth+1),lang+theme);
          await meta.locator('button').filter({hasText:/./}).nth(1).click();
          await page.locator('.modal-body textarea').waitFor();
          assert.ok(await page.locator('.action-modal-root .modal-body').evaluate(el=>el.scrollWidth<=el.clientWidth+1),lang+theme);
          await page.keyboard.press('Escape');
        }
      }
      assert.deepEqual(errors,[]);
      console.log('PASS reply, Escape, jump, hide, edit, cancel and retract, reader, 18 locales/themes');
      return;
    }
    if (process.env.NG_TEST_LEAVE === '1') {
      const menu = page.locator('.rail-btn--brand');
      const leave = page.locator('[data-project-action=leave]');
      for (const mode of ['?reader','?member-channels','?moderator-channels','']) {
        await page.goto(url+'/'+mode+'#leave');
        await page.locator('.chat-composer textarea').waitFor();
        await menu.click();
        await leave.click({timeout:2500});
        if (!mode) {
          await page.getByText('Projede en az bir yönetici kalmalı.',{exact:true}).waitFor();
          assert.equal(await page.locator('[data-leave-confirm]').count(),0);
        } else {
          await page.keyboard.press('Escape');
          assert.equal(await page.evaluate(()=>window.calls.includes('leave_request')),false);
          await menu.click();
          await leave.click();
          await page.locator('[data-leave-confirm]').click();
          await page.locator('[data-leave-code][readonly]').waitFor();
          assert.equal(await page.locator('[data-leave-code]').inputValue(),'ngleave1:sample');
        }
      }
      await page.keyboard.press('Escape');
      const person=page.locator('button.person-row:visible').filter({hasText:'@deniz_2'});
      if(!await person.count()) await page.getByRole('button',{name:'Üyeler',exact:true}).first().click();
      await person.click();
      await page.locator('[data-review-leave]').click();
      await page.locator('[data-leave-code]').fill('invalid');
      await page.locator('[data-leave-confirm]').click();
      await page.locator('[data-leave-error]').filter({hasText:'doğrulanamadı'}).waitFor();
      await page.locator('[data-leave-code]').fill('ngleave1:sample');
      await page.locator('[data-leave-confirm]').click();
      await page.locator('[data-leave-confirm]').waitFor({state:'detached'});
      await page.waitForFunction(()=>!!window.releaseList);
      await person.waitFor({state:'detached',timeout:1500});
      await page.evaluate(()=>window.releaseList());
      await page.waitForFunction(()=>!!window.releaseSync);
      await page.evaluate(()=>window.releaseSync());
      assert.equal(await person.count(),0);
      assert.deepEqual(errors,[]);
      console.log('PASS leave request roles, Escape, last admin, invalid code and approval');
      return;
    }
    if (process.env.NG_TEST_HANDOFF === '1') {
      const openCard=async()=>{
        const person=page.locator('button.person-row:visible').filter({hasText:'@deniz_2'});
        if(!await person.count()) await page.getByRole('button',{name:'Üyeler',exact:true}).first().click();
        await person.click();
        await page.locator('.person-card').waitFor();
      };
      const handoff=page.locator('[data-transfer-admin]');
      for(const mode of ['?reader','?member-channels','?moderator-channels','']){
        await page.goto(url+'/'+mode);
        await page.locator('.chat-composer textarea').waitFor();
        await openCard();
        assert.equal(await handoff.count(),mode?0:1);
      }
      await handoff.click();
      await page.keyboard.press('Escape');
      assert.equal(await page.evaluate(()=>window.calls.includes('transfer_admin')),false);
      await openCard();
      await handoff.click();
      await page.locator('[data-confirm-transfer]').click();
      await page.locator('.person-card').waitFor({state:'detached'});
      await openCard();
      assert.equal(await handoff.count(),0);
      assert.equal(await page.evaluate(()=>window.calls.filter(c=>c==='transfer_admin').length),1);
      assert.deepEqual(errors,[]);
      console.log('PASS handoff permissions, cancellation, confirmation and new role');
      return;
    }
    if (process.env.NG_TEST_RENAME === '1') {
      const brand = page.locator('.rail-btn--brand');
      const rename = page.locator('[data-project-action=rename]');
      for (const role of ['moderator-channels','member-channels','reader']) {
        await page.goto(url+'/?'+role);
        await page.locator('.chat-composer textarea').waitFor();
        await brand.click();
        await page.locator('.project-local').first().waitFor();
        assert.equal(await rename.count(),0);
      }
      await page.goto(url);
      await page.locator('.chat-composer textarea').waitFor();
      await brand.click();
      await rename.click();
      const field=page.locator('[data-project-name]');
      assert.equal(await field.inputValue(),'Örnek');
      await field.fill('İptal');
      await page.keyboard.press('Escape');
      assert.equal(await page.evaluate(()=>window.menuCalls?.length||0),0);
      await brand.click();
      await rename.click();
      await field.fill('Atlas 日本');
      await field.press('Enter');
      await page.locator('.rail-btn[title="Atlas 日本"]').or(page.getByText('Atlas 日本',{exact:true})).first().waitFor();
      assert.deepEqual(errors,[]);
      console.log('PASS project rename keyboard, cancellation and role gating');
      return;
    }
    if (process.env.NG_TEST_PROJECT_MENU === '1') {
      await page.goto(url + '/?menu');
      const action = key => page.locator('[data-project-action="'+key+'"]');
      const menu = page.locator('.rail-btn--brand');
      await menu.click();
      await action('reconnect').click();
      await page.waitForFunction(() => window.menuCalls?.length === 1);
      await page.evaluate(() => window.pick = 'wrong');
      await action('reconnect').click();
      await page.locator('.project-list-error').filter({hasText:/proje/i}).waitFor();
      await page.evaluate(() => window.pick = 'correct');
      await action('reconnect').click();
      await action('folder').click();
      await action('favorite').click();
      await action('unfavorite').waitFor();
      await action('hide').click();
      await action('cancel').click();
      await action('hide').click();
      await action('confirm').click();
      await action('restore').waitFor();
      await page.keyboard.press('Escape');
      await menu.click();
      await action('restore').click();
      await action('unfavorite').waitFor();
      assert.deepEqual(await page.evaluate(() => window.menuCalls.map(x=>x.action)),
        ['reconnect','reconnect','reconnect','folder','favorite','hide','restore']);
      await page.keyboard.press('Escape');
      assert.ok(await menu.evaluate(el=>el === document.activeElement));
      for (const lang of ['tr','en','de','fr','es','zh-Hant','zh-Hans','ja','ko']) {
        for (const theme of ['dark','light']) {
          await page.evaluate(([lang,theme])=>{
            localStorage.setItem('netground.language',lang);
            localStorage.setItem('netground.theme',theme);
          },[lang,theme]);
          await page.reload();
          await menu.click();
          await action('reconnect').waitFor();
          assert.ok(await page.locator('.action-modal-root .modal-body').evaluate(el=>el.scrollWidth<=el.clientWidth+1),lang+theme);
        }
      }
      assert.deepEqual(errors,[]);
      console.log('Project menu passed including reconnect, cancel, wrong folder, favorite, Explorer, remove, restore, Escape and 18 locale/theme combinations.');
      return;
    }
    if (process.env.NG_TEST_P2P_NOTIFICATION === '1') {
      for (const [trigger, name] of [['manual', 'Atlas P2P Upgrade'], ['automatic', 'Atlas P2P Upgrade'], ['automatic', null]]) {
        await page.goto(url + '/?p2p-notification');
        await page.getByRole('heading', { name: '#genel', exact: true }).waitFor();
        await page.evaluate(() => {
          const toasts = document.querySelector('#toast-region');
          window.updateNotices = [];
          new MutationObserver(() => {
            for (const toast of toasts.querySelectorAll('.toast')) {
              if (toast.textContent.includes('yeni şifreli güncelleme alındı')) {
                window.updateNotices.push(toast.textContent);
              }
            }
          }).observe(toasts, { childList: true });
        });
        if (trigger === 'manual') await page.getByRole('button', { name: 'Güncellemeleri al', exact: true }).click();
        await page.evaluate(() => window.emitProjectUpdate());
        await page.waitForFunction(() => window.calls.includes('fetch_repo'));
        assert.deepEqual(await page.evaluate(() => window.updateNotices), [],
          'A notification must wait while the first sync resolves the project name');
        await page.evaluate(name => window.completeNameSync(name), name);
        await page.getByText(`${name ?? 'Proje'}: yeni şifreli güncelleme alındı`, { exact: true }).waitFor();
        const notices = await page.evaluate(() => window.updateNotices);
        assert(notices.length > 0 && notices.every(notice => notice.startsWith(name ?? 'Proje:')));
      }
      assert.deepEqual(errors, []);
      console.log('P2P project name notification passed for manual sync, automatic sync and missing metadata.');
      return;
    }
    if (process.env.NG_TEST_CHAT_CHANNELS === '1') {
      const button = name => page.getByRole('button', { name, exact: true });
      for (const mode of ['moderator-channels','reader','member-channels']) {
        await page.goto(url + '/?' + mode);
        const toggle = button('Arşivlenen kanallar');
        await toggle.press('Enter', { timeout: 3000 });
        assert.equal(await toggle.getAttribute('aria-expanded'), 'false');
        assert.equal(await button('tasarim-ekibi').count(), 0);
        await toggle.press('Space');
        const archived = button('tasarim-ekibi');
        await archived.press('Shift+F10');
        const dialog = page.getByRole('dialog');
        await dialog.getByText('Kanalı aç').waitFor();
        assert.equal(await dialog.getByText('Kanalı geri aç').count(), Number(mode === 'moderator-channels'));
        await page.keyboard.press('Escape');
        assert(await archived.evaluate(el => document.activeElement === el));
        await button('genel').click({button: 'right'});
        await dialog.getByText('Kanalı aç').waitFor();
        assert.equal(await dialog.getByText('Kanalı düzenle').count(), 0);
        await page.keyboard.press('Escape');
      }
      for (const query of ['', '/?p2p']) {
        await page.goto(url + query);
        const composer = page.getByRole('textbox', { name: 'Mesaj metni' });
        await composer.fill('yerel-mesaj');
        await page.evaluate(() => { window.offline = true; window.calls = []; });
        await button('Gönder').click();
        await page.getByText('yerel-mesaj', { exact: true }).waitFor();
        const sends = await page.evaluate(() => window.calls.filter(c => ['send_channel_message', 'sync_p2p_repo'].includes(c)));
        assert.deepEqual(sends, query ? ['send_channel_message','sync_p2p_repo'] : ['send_channel_message']);
        if (query) {
          await page.getByText('Mesaj bu cihazda kaydedildi. Eşitleme bekleniyor.').waitFor();
          assert.equal(await composer.inputValue(), '');
        }
      }
      const heading = name => page.getByRole('heading', { name, exact: true });
      const field = page.getByRole('textbox', { name: 'Kanal adı', exact: true });
      await page.goto(url);
      await button('Kanal ekle').press('Enter');
      await field.waitFor();
      assert(await field.evaluate(el => document.activeElement === el));
      await field.press('Escape');
      assert(await button('Kanal ekle').evaluate(el => document.activeElement === el));
      await button('Kanal ekle').click();
      await field.fill('genel');
      await field.press('Enter');
      await page.getByRole('alert').getByText('Bu kanal adı zaten kullanılıyor.').waitFor();
      assert.equal(await field.inputValue(), 'genel');
      await field.fill('tasarim');
      await page.getByLabel('Kanal konusu',{exact:true}).fill('Yayın hazırlığı',{ timeout: 2500 });
      await page.getByLabel('Kategori',{exact:true}).fill('Ürün 設計');
      await page.getByLabel('Sıra',{exact:true}).fill('2');
      await field.press('Enter');
      await heading('#tasarim').waitFor();
      await heading('Ürün 設計').waitFor();
      await page.getByText('Yayın hazırlığı',{exact:true}).waitFor();
      await button('Kanal işlemleri · tasarim').click();
      await page.getByRole('dialog').getByText('Kanalı düzenle').click();
      assert.equal(await page.getByLabel('Sıra',{exact:true}).inputValue(),'2');
      await field.fill('Ürün Kanalı');
      await field.press('Enter');
      await heading('#Ürün Kanalı').waitFor();
      await button('Kanalı düzenle').click();
      await field.fill('tasarim-ekibi');
      await field.press('Enter');
      await heading('#tasarim-ekibi').waitFor();
      await button('Kanalı düzenle').click();
      await button('Kanalı arşivle').click();
      await button('Arşivle').click();
      await heading('Arşivlenen kanallar').waitFor();
      await page.getByText(/Kanal arşivlendi.*Mesaj geçmişini/).waitFor();
      assert.equal(await page.getByRole('textbox', { name: 'Mesaj metni' }).count(), 0);
      const restore = button('Kanalı geri aç');
      assert.equal(await restore.count(), 1);
      await restore.press('Enter');
      const confirm = page.getByRole('dialog').getByRole('button', { name: 'Geri aç', exact: true });
      await confirm.press('Escape');
      assert(await restore.evaluate(el => document.activeElement === el));
      await restore.press('Enter');
      await page.evaluate(() => { window.rejectNextRestore = true; });
      await confirm.press('Enter');
      await page.getByRole('alert').getByText('Bu kanal adı zaten kullanılıyor.').waitFor();
      assert(await confirm.evaluate(el => !el.disabled && document.activeElement === el));
      assert.equal(await page.getByRole('textbox', { name: 'Mesaj metni' }).count(), 0);
      await confirm.press('Enter');
      await page.getByRole('textbox', { name: 'Mesaj metni' }).waitFor();
      assert.equal(await heading('Arşivlenen kanallar').count(), 0);
      assert(await heading('#tasarim-ekibi').evaluate(el => document.activeElement === el));
      await button('Kanalı düzenle').waitFor();
      await button('genel').click();
      await page.getByText('Örnek sohbet mesajı', { exact: true }).waitFor();
      await page.goto(url + '/?member-channels');
      await page.getByText('Örnek sohbet mesajı', { exact: true }).waitFor();
      assert.equal(await button('Kanal ekle').count(), 0);
      assert.equal(await button('Kanalı düzenle').count(), 0);
      for (const role of ['member-channels', 'reader', 'moderator-channels']) {
        await page.goto(url + '/?' + role);
        await button('tasarim-ekibi').click();
        await page.getByText(/Kanal arşivlendi.*Mesaj geçmişini/).waitFor();
        assert.equal(await restore.count(), role === 'moderator-channels' ? 1 : 0);
      }
      for (const lang of ['tr','en','de','fr','es','zh-Hant','zh-Hans','ja','ko']) {
        for (const theme of ['dark','light']) {
          await page.evaluate(([lang, theme]) => {
            localStorage.setItem('netground.language', lang);
            localStorage.setItem('netground.theme', theme);
          }, [lang, theme]);
          await page.reload();
          await button('tasarim-ekibi').click();
          const labels = await page.evaluate(async () => {
            const { t } = await import('/src/i18n.js');
            return [t('Kanalı geri aç'), t('Geri aç'), t('Mesaj metni')];
          });
          assert.equal(await page.locator('html').getAttribute('lang'), lang);
          assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
          await button(labels[0]).press('Enter');
          const modal = page.getByRole('dialog');
          await modal.getByText(/#tasarim-ekibi/).waitFor();
          const overflow = await page.evaluate(() => [...document.querySelectorAll(
            '.chat-subheader, .chat-subheader button, .modal-body, .modal-body button'
          )].filter(el => el.scrollWidth > el.clientWidth + 2).map(el => el.className));
          assert.deepEqual(overflow, [], lang + ' ' + theme);
          await modal.getByRole('button', {name: labels[1], exact: true}).press('Enter');
          await page.getByRole('textbox', { name: labels[2], exact: true }).waitFor();
          const editLabel = await page.evaluate(async () => (await import('/src/i18n.js')).t('Kanalı düzenle'));
          await button(editLabel).click();
          await modal.locator('#channel-topic').waitFor();
          assert.deepEqual(await modal.evaluate(el => [...el.querySelectorAll('.modal-body, form, button, label')]
            .filter(control => control.scrollWidth > control.clientWidth + 2)
            .map(control => control.className)), [], lang + ' ' + theme + ' channel editor');
          await page.keyboard.press('Escape');
        }
      }
      assert.deepEqual(errors, []);
      console.log('Chat channels passed for keyboard focus, validation, rename, archive, restore, four roles, nine locales and two themes.');
      return;
    }
    await page.goto(url);
    await page.getByRole('heading', { name: '#genel', exact: true }).waitFor();
    if (!(await page.getByRole('searchbox', { name: 'Üye ara' }).isVisible())) {
      await page.locator('#context-toggle').click();
    }
    if (process.env.NG_TEST_KEYBOARD_MATRIX === '1') {
      try {
        await require('./workspace_keyboard.cjs').runKeyboardMatrix(page, errors);
      } finally { await browser.close(); server.close(); }
      return;
    }
    const click = text=>page.getByRole('button',{name:text,exact:true}).first().click();
    if (process.env.NG_TEST_LANGUAGES === '1') {
      await click('Ayarlar');
      await page.locator('[data-category=appearance]').first().click();
      const languages = [['en','Appearance','Settings'],['de','Darstellung','Einstellungen'],['fr','Apparence','Paramètres'],['es','Apariencia','Ajustes'],['zh-Hant','外觀','設定'],['zh-Hans','外观','设置'],['ja','外観','設定'],['ko','모양','설정'],['tr','Görünüm','Ayarlar']];
      for (const [code, heading] of languages) {
        await page.locator('#ui-language').selectOption(code);
        await page.getByRole('heading',{name:heading,exact:true}).waitFor();
        assert.equal(await page.locator('html').getAttribute('lang'),code);
        assert.equal(await page.evaluate(()=>localStorage.getItem('netground.language')),code);
        assert.equal(await page.locator('#ui-language').evaluate(e=>e===document.activeElement),true);
        const search = page.locator('.preferences input[type=search]');
        await search.fill(heading);
        await search.dispatchEvent('keydown',{key:'Enter',isComposing:true,keyCode:229});
        assert.equal(await search.inputValue(),heading);
        await search.dispatchEvent('compositionend');
        await search.press('ArrowDown');
        assert.equal(await page.locator('button[data-category=appearance]').evaluate(e=>e===document.activeElement),true);
        await page.keyboard.press('Enter');
        await page.getByRole('heading',{name:heading,exact:true}).waitFor();
        const translate = key => page.evaluate(async key => (await import('/src/i18n.js')).t(key), key);
        const rail = page.locator('[data-i18n-aria="Çalışma Alanları"]');
        assert.equal(await rail.getAttribute('aria-label'),await translate('Çalışma Alanları'));
        const queries = {en:'security number',de:'Sicherheitsnummer',fr:'numéro de sécurité',es:'número de seguridad','zh-Hant':'安全號碼','zh-Hans':'安全号码',ja:'セキュリティ番号',ko:'보안 번호',tr:'güvenlik numarası'};
        await search.fill(queries[code]);
        await search.press('Enter');
        await page.locator('.preferences[data-category=security] .advanced-security[open]').waitFor();
        for (const [category,key] of [['device','Kurtarma kitini hazırla'],['vault','Yedekten geri yükle'],['people','Üye davet et'],['mcp','Proje erişim izinleri']]) {
          await page.locator(`button[data-category=${category}]`).click();
          const label = await translate(key);
          await page.getByText(label,{exact:true}).first().waitFor({state:'attached'});
          if (code !== 'tr') assert.notEqual(label,key,`${code} failed to translate ${key}`);
        }
        await page.locator('[data-category=appearance]').first().click();
        await page.getByRole('heading',{name:heading,exact:true}).waitFor();
        const overflow = await page.evaluate(()=>[...document.querySelectorAll('.preferences-pane,.settings-controls,.app-shell')].filter(e=>e.scrollWidth>e.clientWidth+2).map(e=>e.className));
        assert.deepEqual(overflow,[],code);
      }
      await page.locator('#ui-language').selectOption('ja');
      await page.reload();
      await page.waitForFunction(()=>document.documentElement.lang==='ja');
      await page.getByRole('button',{name:'設定',exact:true}).first().click();
      await page.locator('[data-category=appearance]').first().click();
      assert.equal(await page.locator('#ui-language').inputValue(),'ja');
      assert.deepEqual(errors,[]);
      console.log('Nine language selector, search IME, keyboard, ARIA, security shortcut, advanced screen, reload and overflow checks passed',page.viewportSize());
      return;
    }
    if (process.env.NG_TEST_SETTINGS_CONTRAST === '1') {
      try {
        await require('./workspace_contrast.cjs').runSettingsContrast(page);
      } finally { await browser.close(); server.close(); }
      return;
    }
    const snap=async name=>{
      await page.waitForTimeout(120);
      if (process.env.NG_SCREEN_DIR) await page.screenshot({path:path.join(process.env.NG_SCREEN_DIR,name+'.png')});
      const overflow=await page.evaluate(()=>[...document.querySelectorAll('.preferences-pane,.settings-controls,.people,.app-shell,.workspace-content,.workspace-topbar,.chat-container,.chat-subheader,.code-toolbar,.tab-bar')].filter(e=>e.scrollWidth>e.clientWidth+2).map(e=>[e.className,e.scrollWidth-e.clientWidth]));
      assert.deepEqual(overflow, [], name);
      assert.deepEqual(errors, [], name);
    };
    try {
      await snap('team');
      if (page.viewportSize().width >= 960) {
        const send = page.getByRole('button', {name:'Gönder', exact:true});
        assert(await send.evaluate(button => {
          const {left, top, width, height} = button.getBoundingClientRect();
          return button.contains(document.elementFromPoint(left + width / 2, top + height / 2));
        }), 'The open member panel must leave the chat Send button reachable');
      }
      const backupLabel = page.locator('.sidebar-scroll .nav-item-label').filter({hasText:'Yedekle ve geri yükle'});
      assert(await backupLabel.evaluate(label => label.scrollWidth <= label.clientWidth),
        'The backup entry must keep its full label readable');
      assert.equal(await page.locator('button.person-row:visible').count(),20);
      const find = page.getByRole('searchbox',{name:'Üye ara'});
      await find.fill('nobody');
      await page.getByText('Üye bulunamadı.').waitFor();
      await find.fill('@deniz');
      await page.locator('button.person-row:visible').click();
      await snap('card');
      await page.keyboard.press('Escape');
      assert(await page.locator('.person-row:focus').count());
      await page.locator('button.person-row:visible').click({button:'right'});
      await page.getByText('Rolü değiştir', {exact:true}).click();
      await page.getByLabel('Yeni rol').selectOption('Moderator');
      const roleSave = page.getByText('Rol değişikliğini onayla');
      await roleSave.click();
      assert(!await page.evaluate(()=>window.calls.includes('set_member_role')));
      await page.getByLabel('Yeni izinleri kontrol ettim.').check();
      await page.evaluate(()=>window.failChange=true);
      await roleSave.click();
      await page.getByText('Erişim güncellenemedi.').waitFor();
      await page.evaluate(()=>window.failChange=false);
      await roleSave.click();
      await page.getByRole('heading',{name:'Moderatör · 1'}).waitFor();
      await click('Paneli kapat');
      await click('Ayarlar');
      for (const id of ['profile','appearance','device','server','about','general','people','labels','p2p','security','vault','mcp']){
        await page.locator('button[data-category='+id+']').click();
        await snap(id);
      }
      const antigravity = page.locator('.client-entry').filter({ has: page.getByRole('heading', { name: 'Antigravity', exact: true }) });
      await antigravity.getByRole('button', { name: 'İzinleri incele' }).click();
      await page.getByLabel('Erişim düzeyi', { exact: true }).selectOption('project-full');
      const fullAccess = page.getByRole('dialog', { name: 'Tam proje erişimi ver' });
      await click('İzni Kaydet');
      await fullAccess.getByText(/antigravity, Örnek projesinde/).waitFor();
      await fullAccess.getByRole('button', { name: 'Vazgeç' }).click();
      assert(!await page.evaluate(() => window.calls.includes('set_mcp_grant')));
      await click('İzni Kaydet');
      await fullAccess.getByRole('button', { name: 'Tam proje erişimi ver' }).click();
      const grant = page.getByRole('row').filter({ hasText: 'antigravity' }).filter({ hasText: 'Örnek' });
      await grant.getByText('Tam proje erişimi', { exact: true }).waitFor();
      await grant.getByRole('button', { name: 'Erişimi kaldır', exact: true }).click();
      await grant.waitFor({ state: 'hidden' });
      const search = page.getByRole('searchbox',{name:'Ayarlarda ara'});
      const category = id => page.locator('button[data-category='+id+']');
      for(const [query,id] of [['yedek','vault'],['sunucu adresi','server'],['doğrulama','security'],
        ['tema','appearance'],['yönetici','people'],['lisans','about'],['mcp','mcp'],['adım','profile']]){
        await search.fill(query);
        await search.press('Enter');
        await page.locator('.preferences[data-category='+id+']').waitFor();
        if(id==='security') await page.locator('.advanced-security[open]').waitFor();
      }
      const display = page.getByLabel('Görünen ad', {exact:true});
      const username = page.getByLabel('Kullanıcı adı', {exact:true});
      const profileStatus = page.locator('.profile-editor [role=status]');
      await display.fill('Buğra Özel');
      await username.fill('@DENIZ_2');
      await click('Kaydet');
      await profileStatus.filter({hasText:'Kullanıcı adı alınmış'}).waitFor();
      await username.fill('@Bugra');
      await page.evaluate(()=>window.offline=true);
      await click('Kaydet');
      await profileStatus.filter({hasText:'Çevrimdışı'}).waitFor();
      assert.equal(await username.inputValue(),'@Bugra');
      await page.evaluate(()=>window.offline=false);
      await click('Kaydet');
      await profileStatus.filter({hasText:'Kaydedildi'}).waitFor();
      assert.equal(await username.inputValue(),'bugra');
      await category('labels').click();
      await page.getByLabel('Yeni görev etiketi').fill('Backend');
      await click('Etiket ekle');
      await page.getByLabel('Backend etiketinin adı').fill('Yönetici');
      await click('Adı kaydet');
      await page.getByLabel('Yönetici etiketinin adı').waitFor();
      await find.fill('@deniz');
      await page.locator('button.person-row:visible').click();
      await page.getByText('Görev etiketi ata',{exact:true}).click();
      await page.getByRole('checkbox',{name:'Yönetici',exact:true}).check();
      await page.keyboard.press('Escape');
      await page.locator('button.person-row:visible').filter({hasText:'@deniz_2 · Yönetici'}).waitFor();
      await page.getByRole('heading',{name:'Moderatör · 1'}).waitFor();
      assert.equal(await page.evaluate(()=>window.calls.filter(c=>c==='set_member_role').length),2);
      await click('Yönetici etiketini kaldır');
      await click('Yönetici etiketini kaldır');
      await page.getByLabel('Yönetici etiketinin adı').waitFor({state:'detached'});
      await category('appearance').click();
      for (const [language, heading] of [['en','Appearance'],['de','Darstellung'],['fr','Apparence'],['es','Apariencia'],['zh-Hant','外觀'],['zh-Hans','外观'],['ja','外観'],['ko','모양'],['tr','Görünüm']]) {
        await page.locator('#ui-language').selectOption(language);
        await page.getByRole('heading',{name:heading,exact:true}).waitFor();
        assert.equal(await page.locator('html').getAttribute('lang'),language);
        assert.equal(await page.evaluate(()=>localStorage.getItem('netground.language')),language);
        assert.equal(await page.locator('#ui-language').evaluate(e=>document.activeElement===e),true);
      }
      await page.locator('[data-choice=light]').click();
      await snap('light');
      await page.keyboard.press('Escape');
      await snap('chat');
      for(const [tab,key] of [['Dosyalar','files'],['Değişiklikler','diff'],['Geçmiş','history']]){
        await page.locator('#nav-sidebar button').filter({hasText:tab}).click(); await snap(key);
      }
      await page.getByText('İlk kayıt').waitFor();
      const author = page.getByText('abcd1234abcd1234',{exact:false});
      assert(!await author.isVisible());
      await page.locator('.commit-row summary').click();
      assert(await author.isVisible());
      await click('Ayarlar');
      await page.locator('.preferences[data-category=appearance]').waitFor();
      await category('server').click();
      const url = page.locator('.settings-controls input').first();
      await url.fill('edited.example');
      page.once('dialog', dialog=>dialog.dismiss());
      await category('about').click();
      assert.equal(await url.inputValue(),'edited.example');
      const base = page.url();
      await page.goto(base+'?reader');
      await page.locator('.chat-composer').waitFor();
      assert(await page.locator('.chat-composer textarea').isDisabled());
      assert.equal(await page.getByRole('button',{name:'Davet et'}).count(),0);
      await click('Profilimi düzenle');
      await display.fill('Deniz');
      await username.fill('deniz_3');
      await click('Kaydet');
      await profileStatus.filter({hasText:'Eşitlenmeyi bekliyor'}).waitFor();
      await page.keyboard.press('Escape');
      await click('Proje ayarları');
      await category('labels').click();
      assert.equal(await page.getByLabel('Yeni görev etiketi').count(),0);
      await page.goto(base+'?p2p');
      await click('Bağlantılar');
      await page.getByRole('button',{name:'Katılım bağlantısını kopyala'}).waitFor();
      assert(await page.evaluate(()=>window.calls.includes('get_p2p_status')));
      await category('vault').click();
      await click('Değişiklikleri geri al');
      await page.locator('.change-group').filter({hasText:'README.md'}).waitFor();
      assert(await page.locator('.panel-scroll > .card').evaluateAll(cards=>
        cards.length === 2 && cards.every(c=>c.scrollHeight <= c.clientHeight + 2)));
      await snap('recovery');
      await page.goto(base+'?empty');
      await click('Ayarlar');
      assert(await category('people').isDisabled());
      await snap('empty');
      await page.goto(base+'?first');
      const firstName = page.locator('#onboard-profile-name');
      await firstName.waitFor();
      assert(await firstName.evaluate(input => {
        const card = input.closest('.onboarding-card').getBoundingClientRect();
        const field = input.getBoundingClientRect();
        return field.left - card.left >= 16 &&
          Math.abs((card.right - field.right) - (field.left - card.left)) < 2;
      }), 'First profile inputs need balanced insets');
      await snap('first');
      console.log('Workspace checks passed', page.viewportSize());
    }catch(e){console.error(e,errors);await snap('failure');throw e}
  } finally {await browser.close();server.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
