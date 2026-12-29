// This file intentionally contains only the reusable keyboard matrix: the
// existing workspace fixture supplies synthetic data and simulated IPC.
// Run: NG_TEST_KEYBOARD_MATRIX=1 node tests/workspace.cjs
const assert = require('node:assert/strict');
const path = require('node:path');

async function runKeyboardMatrix(page, errors, screenDir = process.env.NG_SCREEN_DIR) {
  // A real settings refresh must not discard an active keyboard destination.
  // Render the same component twice with unchanged scope, modelling an async backend update.
  const refresh = await page.evaluate(async () => {
    const { renderSettingsView } = await import('/src/views/settings_view.js');
    const host = document.createElement('div');
    document.body.append(host);
    const current = document.activeElement;
    const state = { category: 'about', workspaces: [], activeRepoId: null, members: [], identity: {}, settingsTarget: null };
    const noop = () => {};
    const actions = { onBack: noop, onOpenRepoModal: noop, onSettings: noop };
    try {
      renderSettingsView(host, state, actions);
      const search = host.querySelector('input[type=search]');
      search.value = 'tema';
      search.dispatchEvent(new Event('input'));
      search.focus();
      search.setSelectionRange(2, 2);
      renderSettingsView(host, state, actions);
      const next = host.querySelector('input[type=search]');
      const searchFocus = document.activeElement === next && next.value === 'tema' && next.selectionStart === 2;
      next.value = '';
      next.dispatchEvent(new Event('input'));
      host.querySelector('button[data-category=device]').focus();
      renderSettingsView(host, state, actions);
      const navigationFocus = document.activeElement === host.querySelector('button[data-category=device]');
      return { searchFocus, navigationFocus };
    } finally {
      host.remove();
      if (current?.isConnected) current.focus();
    }
  });
  assert.deepEqual(refresh, { searchFocus: true, navigationFocus: true }, 'same-settings refresh keeps search caret and navigation focus');

  const keyTo = async (locator, label) => {
    locator = locator.first();
    await locator.waitFor({ state: 'visible' });
    for (let tabs = 0; tabs < 150; tabs++) {
      if (await locator.evaluate(element => element === document.activeElement || element.contains(document.activeElement))) return tabs;
      await page.keyboard.press('Tab');
    }
    throw Error('Unreachable by Tab: ' + label + ' actual=' + await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 150)));
  };
  const enter = async (locator, label) => {
    const tabs = await keyTo(locator, label);
    await page.keyboard.press('Enter');
    await page.waitForTimeout(70);
    console.log('KEY', label, tabs);
  };
  const button = (name, scope = page) => scope.getByRole('button', { name, exact: true });
  const sidebar = page.locator('#nav-sidebar');
  const category = id => page.locator('button[data-category=' + id + ']');
  const nav = name => button(name, sidebar);
  const openChat = async () => {
    await enter(nav('genel'), 'chat');
    await page.getByRole('heading', { name: '#genel', exact: true }).waitFor();
  };
  const openCategory = async id => {
    await enter(category(id), 'category ' + id);
    await page.locator('.preferences[data-category=' + id + ']').waitFor();
  };
  const capture = async name => {
    await page.waitForTimeout(150);
    const overflow = await page.evaluate(() => [...document.querySelectorAll(
      '.preferences-pane,.settings-controls,.people,.app-shell,.workspace-content,.workspace-topbar,.chat-container,.chat-subheader,.code-toolbar,.tab-bar'
    )].filter(element => element.clientWidth > 0 && element.scrollWidth > element.clientWidth + 2)
      .map(element => [element.className, element.scrollWidth - element.clientWidth]));
    assert.deepEqual(overflow, [], name + ' overflow');
    assert.deepEqual(errors, [], name + ' page errors');
    if (screenDir) await page.screenshot({ path: path.join(screenDir, name + '.png') });
  };
  for (const [width, height] of [[1280, 720], [1024, 768]]) {
    await page.setViewportSize({ width, height });
    for (const theme of ['dark', 'light']) {
      const prefix = width + 'x' + height + '-' + theme;
      await enter(button('Ayarlar'), 'settings');
      await openCategory('appearance');
      const themeOption = page.locator('[data-choice=' + theme + ']');
      await enter(themeOption, 'theme ' + theme);
      assert.equal(await themeOption.getAttribute('aria-pressed'), 'true');
      await page.keyboard.press('Escape');
      await openChat();
      await capture(prefix + '-chat');

      const toggle = page.locator('#context-toggle');
      if (await toggle.getAttribute('aria-expanded') !== 'true') await enter(toggle, 'members open');
      await capture(prefix + '-members');
      const row = page.locator('#context-inspector .person-row').first();
      await enter(row, 'member card');
      await page.locator('.person-card').waitFor();
      await capture(prefix + '-card');
      await page.keyboard.press('Escape');
      assert(await row.evaluate(element => element === document.activeElement), prefix + ' member focus restoration');
      await enter(page.locator('#context-close'), 'close members');

      for (const [title, id] of [['Dosyalar', 'files'], ['Değişiklikler', 'changes'], ['Geçmiş', 'history']]) {
        await enter(nav(title), id);
        await capture(prefix + '-' + id);
      }
      await openChat();
      await enter(nav('Davet et'), 'invite');
      await page.locator('.preferences[data-category=people]').waitFor();
      await capture(prefix + '-invite');
      for (const id of ['profile', 'appearance', 'device', 'mcp', 'server', 'about', 'general', 'people', 'labels', 'p2p', 'security', 'vault']) {
        await openCategory(id);
        await capture(prefix + '-' + id);
      }
      await enter(button('Değişiklikleri geri al'), 'recovery');
      await capture(prefix + '-recovery');
      await openChat();
      console.log('PASS ' + prefix);
    }
  }
  console.log('PASS Edge keyboard matrix');
}

module.exports = { runKeyboardMatrix };

