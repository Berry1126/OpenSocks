// Run the shipped LuCI script with delayed API responses, without a router.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const page = fs.readFileSync('openwrt/luci-app-opensocks/luasrc/view/opensocks/status.htm', 'utf8');
const js = page.split('<script type="text/javascript">')[1].split('</script>')[0].replace(/<%.*?%>/g, '');
const fields = new Map(), requests = [], timers = new Map();
function field(id) {
    if (!fields.has(id)) fields.set(id, {
        style: {}, value: '', addEventListener(k, cb) { this[k] = cb; }
    });
    return fields.get(id);
}
for (const id of ['slot2', 'slot3']) {
    Object.defineProperties(field('os-cfg-'+id+'-line'), {
        options: {value: new Set(['0'])},
        innerHTML: {set() { this.options.clear(); this.options.add('0'); }},
        value: {get() { return this.selected; },
                set(v) { this.selected = this.options.has(v) ? v : ''; }},
        appendChild: {value(o) { this.options.add(String(o.value)); }}
    });
}
const document = {
    getElementById: field, querySelectorAll: () => [], createElement: () => ({}),
    addEventListener(k, cb) { this[k] = cb; }
};
function fetch(url, options) {
    return new Promise(resolve => requests.push({
        url, options, reply(data) {
            resolve({ok:true, text:async () => JSON.stringify(data)});
        }
    }));
}
function last(path) { return requests.filter(r => r.url === '/'+path).at(-1); }
function tick(ms) {
    const callback = [...timers].find(([, delay]) => delay === ms)?.[0];
    assert.ok(callback, 'timer missing: '+ms);
    timers.delete(callback);
    callback();
}
const flush = () => new Promise(resolve => setImmediate(resolve));
vm.runInNewContext(js, {
    document, fetch,
    setTimeout(f, ms) { timers.set(f, ms); return f; },
    clearTimeout(f) { timers.delete(f); }
});
(async () => {
    const state = {sessionCount:1, slot2LineID:42, slot3LineID:75};
    const count = field('os-cfg-session-count'), save = field('os-save');
    const slot = field('os-cfg-slot2-line');
    assert.equal(save.disabled, true);
    last('status').reply(state);
    await flush();
    assert.equal(slot.value, '42');
    count.value = '2';
    count.change();
    tick(5000);
    last('status').reply(state);
    await flush();
    assert.equal(slot.disabled, false);
    save.onclick();
    const posted = () => JSON.parse(last('settings').options.body);
    assert.equal(posted().slot2_line_id, 42);
    assert.equal(posted().slot3_line_id, 75);
    last('settings').reply({ok:true});
    await flush();
    last('status').reply({...state, sessionCount:2});
    last('lines').reply({lines:[]});
    await flush();
    assert.equal(slot.value, '42');
    slot.value = '0';
    slot.change();
    save.onclick();
    assert.equal(posted().slot2_line_id, 0);
    // A slow reconnect can leave the form editable for several seconds.
    const domains = field('os-cfg-indomains');
    domains.value = 'one.example\ntwo.example';
    domains.input();
    last('settings').reply({ok:true});
    await flush();
    last('status').reply({...state, slot2LineID:0, sessionCount:2});
    await flush();
    assert.equal(domains.value, 'one.example\ntwo.example');
    save.onclick();
    assert.equal(posted().include_domains, domains.value);
    last('settings').reply({error:'commit failed'});
    await flush();
    last('status').reply({...state, vip:true, freeOnly:true});
    await flush();
    assert.equal(domains.value, 'one.example\ntwo.example');
    assert.equal(field('os-cfg-free').disabled, true);
    save.onclick();
    assert.ok(!('free_only' in posted()), 'disabled VIP option must preserve the saved preference');
    // Background/foreground transitions must not create concurrent polls.
    for (let i=0; i<6; i++) { document.hidden = i%2===0; document.visibilitychange(); }
    assert.equal(requests.filter(r => r.url==='/traffic').length, 1);
    last('traffic').reply({});
    await flush();
    tick(1000);
    assert.equal(requests.filter(r => r.url==='/traffic').length, 2);
    console.log('LuCI state, line selection and polling passed');
})().catch(e => { console.error(e); process.exitCode = 1; });
