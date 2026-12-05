import { expect, it, vi } from 'vitest';
import { createKevFeed } from '../src/server/connectors/kev.js';

it('publishes real checks, sends the ETag, and retains verified data during an outage', async () => {
  const payload = { catalogVersion: '2026.12.01', count: 1, vulnerabilities: [{
    cveID: 'CVE-2026-12345', vulnerabilityName: 'Example advisory', vendorProject: 'Vendor',
    product: 'Product', dateAdded: '2026-12-01', requiredAction: 'Apply the vendor update.'
  }] };
  const request = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(payload, { headers: { etag: 'fixture-tag' } }))
    .mockResolvedValueOnce(new Response(null, { status: 304 }))
    .mockRejectedValueOnce(new Error('network unavailable'));
  const publish = vi.fn();
  const feed = createKevFeed(publish, request);
  try {
    await feed.check();
    expect(publish).toHaveBeenCalledWith(expect.objectContaining({ status: 'checking' }));
    expect(feed.snapshot()).toMatchObject({ status: 'current', total: 1 });
    await feed.check();
    expect(request.mock.calls[1][1]?.headers).toEqual({ 'If-None-Match': 'fixture-tag' });
    expect(feed.snapshot().history[0].message).toBe('Catalog is unchanged');
    await feed.check();
    expect(feed.snapshot()).toMatchObject({ status: 'unavailable', total: 1, entries: [{ id: 'CVE-2026-12345' }] });
  } finally {
    feed.stop();
  }
});
