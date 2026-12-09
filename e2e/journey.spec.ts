import { expect, test } from '@playwright/test';

test('sase-data-secops lab loads behind Access, shows the lease screen, and the API answers', async ({ page, request }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));

  // The E2E service token skips the router lease (router PR 118), so the API answers directly.
  // A cold Cloud Run instance can exceed the router's 15s limit on the first call, so poll until it is warm.
  await expect
    .poll(
      async () => {
        const res = await request.get('/api/sase-data-secops/state');
        // A redirect to a login page also ends in 200, so require a JSON body.
        return res.status() === 200 && (res.headers()['content-type'] ?? '').includes('json') ? 200 : -res.status();
      },
      { timeout: 90_000, intervals: [1_000, 5_000, 10_000] }
    )
    .toBe(200);

  await page.goto('/sase-data-secops');
  // The lab shell shows the lease screen (Turnstile-protected) before the panes, which an automated client cannot pass.
  await expect(page.getByRole('heading', { name: 'SASE, Data Security & SecOps SOAR' })).toBeVisible({ timeout: 30_000 });
  expect(errors).toEqual([]);
});
