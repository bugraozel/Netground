const assert = require('node:assert/strict');

async function runSettingsContrast(page) {
  const category = name => page.locator(`button[data-category=${name}]`);
  await page.getByRole('button', { name: 'Ayarlar', exact: true }).click();
  const failures = [];

  for (const [theme, label] of [['light', 'Açık'], ['dark', 'Koyu']]) {
    await category('appearance').click();
    await page.getByRole('button', { name: label, exact: true }).click();
    await page.locator(`html[data-theme=${theme}]`).waitFor();

    for (const pane of ['profile', 'people', 'labels', 'p2p']) {
      await category(pane).click();
      if (pane === 'people') {
        await page.getByRole('button', { name: 'Üye davet et', exact: true }).click();
      }
      const scores = await page.locator(
        '.preferences :is(.input, .select, .textarea):enabled:visible',
      ).evaluateAll(controls => {
        function luminance(color) {
          const values = color.match(/[\d.]+/g).slice(0, 3).map(value => Number(value) / 255);
          const linear = values.map(value => value <= 0.04045
            ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
          return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
        }

        function ratio(first, second) {
          const a = luminance(first);
          const b = luminance(second);
          return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
        }

        function surface(el) {
          for (let node = el; node; node = node.parentElement) {
            const color = getComputedStyle(node).backgroundColor;
            if (color !== 'rgba(0, 0, 0, 0)') return color;
          }
          throw Error('No painted settings surface');
        }

        return controls.map(control => {
          const style = getComputedStyle(control);
          const outside = surface(control.parentElement);
          const hint = control.matches(':placeholder-shown')
            ? getComputedStyle(control, '::placeholder') : null;
          return {
            name: control.getAttribute('aria-label') || control.labels?.[0]?.textContent.trim() || control.id,
            boundary: Math.max(ratio(style.borderTopColor, outside), ratio(style.backgroundColor, outside)),
            text: ratio(style.color, style.backgroundColor),
            placeholder: hint ? ratio(hint.color, style.backgroundColor) : null,
            placeholderOpacity: hint ? Number(hint.opacity) : null,
          };
        });
      });

      assert(scores.length > 0, `${theme}/${pane} has no controls to check`);
      for (const score of scores) {
        const name = `${theme}/${pane}/${score.name}`;
        const hint = score.placeholder === null ? '' : ` placeholder=${score.placeholder.toFixed(2)}`;
        console.log(`${name} boundary=${score.boundary.toFixed(2)} text=${score.text.toFixed(2)}${hint}`);
        if (score.boundary < 3) failures.push(`${name}: boundary below 3:1`);
        if (score.text < 4.5) failures.push(`${name}: text below 4.5:1`);
        if (score.placeholder !== null && score.placeholder < 4.5) {
          failures.push(`${name}: placeholder below 4.5:1`);
        }
        if (score.placeholderOpacity !== null && score.placeholderOpacity !== 1) {
          failures.push(`${name}: placeholder opacity invalidates its contrast measurement`);
        }
      }
    }
  }

  assert.deepEqual(failures, []);
}

module.exports = { runSettingsContrast };
