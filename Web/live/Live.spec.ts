import { expect, test } from '@playwright/test';
import { DecodeBootstrap, RecordValue } from '../src/Api/Wire.ts';
import { DecodeEvents, DecodeOverview } from '../src/Api/ResDecode.ts';
import { ParsePublicConfiguration } from '../src/Api/ConfigDoc.ts';

test('真实后端提供可消费的实例身份、事件及配置', async ({ page }) => {
    let NonReadRequests = 0;
    page.on('request', Request => {
        const Path = new URL(Request.url()).pathname;
        if (Path.startsWith('/Operations/') && Request.method() !== 'GET') NonReadRequests += 1;
    });
    const BootstrapResponse = page.waitForResponse(
        Response => new URL(Response.url()).pathname === '/Operations/Bootstrap',
    );
    const OverviewResponse = page.waitForResponse(
        Response => new URL(Response.url()).pathname === '/Operations/Overview',
    );
    const EventsResponse = page.waitForResponse(
        Response => new URL(Response.url()).pathname === '/Operations/Events',
    );
    const Document = await page.goto('/?source=live');
    expect(Document?.status()).toBe(200);
    await expect(page.getByRole('button', { name: '数据源：真实实例', exact: true })).toBeVisible();
    await expect(page.getByRole('region', { name: '运行趋势', exact: true })).toBeVisible();
    const BootstrapWire = await BootstrapResponse;
    const OverviewWire = await OverviewResponse;
    const EventsWire = await EventsResponse;
    expect(BootstrapWire.status()).toBe(200);
    expect(OverviewWire.status()).toBe(200);
    expect(EventsWire.status()).toBe(200);
    const { InstanceKey, ProcessId, Incarnation } = DecodeBootstrap(await BootstrapWire.json());
    expect(InstanceKey.trim().length > 0).toBe(true);
    expect(/^[0-9a-f]{32}$/.test(Incarnation)).toBe(true);
    const OverviewEnvelope = RecordValue(await OverviewWire.json());
    const EventsEnvelope = RecordValue(await EventsWire.json());
    expect(OverviewEnvelope.status).toBe('ok');
    expect(EventsEnvelope.status).toBe('ok');
    const Overview = DecodeOverview(OverviewEnvelope.value);
    const Events = DecodeEvents(EventsEnvelope.value);
    expect(Overview.Process.Id).toBe(ProcessId);
    for (const Event of Events.Items) if (Event.ProcessId !== '0') expect(Event.ProcessId).toBe(ProcessId);

    const ConfigResponse = page.waitForResponse(
        Response => new URL(Response.url()).pathname === '/Operations/Configuration',
    );
    const ConfigPage = await page.goto('/configuration?source=live');
    expect(ConfigPage?.status()).toBe(200);
    expect((await ConfigResponse).status()).toBe(200);
    const Editor = page.getByRole('textbox', { name: '配置 JSON', exact: true });
    await expect(Editor).toBeVisible();
    const Text = await Editor.inputValue();
    const Parsed = ParsePublicConfiguration(Text);
    expect(Parsed.Ok).toBe(true);
    const Configuration = RecordValue(JSON.parse(Text));
    expect(Object.hasOwn(Configuration, 'Recognition')).toBe(false);
    const Listeners = RecordValue(Configuration.Listeners);
    expect(Array.isArray(Listeners.Tcp)).toBe(true);
    for (const Listener of Listeners.Tcp as unknown[])
        expect(typeof RecordValue(Listener).Recognition).toBe('object');

    for (const Path of ['/protocols', '/resources']) {
        const Response = await page.goto(Path + '?source=live');
        expect(Response?.status()).toBe(200);
        await expect(page.getByRole('button', { name: '数据源：真实实例', exact: true })).toBeVisible();
    }
    expect(NonReadRequests).toBe(0);
});
