'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { decideStep, init } = require('../../assets/js/core-integrity.js');

const CONFIG = { maxRetries: 5 };

function previous(overrides) {
    return Object.assign({
        cursor: 0,
        total: 200,
        passComplete: false,
        retries: 0,
        changed: 0,
        missing: 0,
        unreadable: 0,
        skipped: 0,
    }, overrides || {});
}

function http(status, body) {
    return { kind: 'http', status: status, body: body };
}

function checked(overrides) {
    return Object.assign({
        status: 'checked',
        cursor: 150,
        total: 200,
        pass_complete: false,
        changed: 1,
        missing: 0,
        unreadable: 0,
        skipped: 0,
    }, overrides || {});
}

test('an advanced checked step continues and keeps the reported counts', () => {
    const result = decideStep(previous(), http(200, JSON.stringify(checked())), CONFIG);

    assert.equal(result.action, 'step');
    assert.equal(result.reason, 'advanced');
    assert.equal(result.state.cursor, 150);
    assert.equal(result.state.total, 200);
    assert.equal(result.state.passComplete, false);
    assert.equal(result.state.retries, 0);
    assert.equal(result.state.changed, 1);
    assert.equal(result.state.missing, 0);
});

test('a completed checked pass reloads only when the cursor reached the total', () => {
    const result = decideStep(
        previous({ cursor: 150 }),
        http(200, JSON.stringify(checked({ cursor: 200, pass_complete: true }))),
        CONFIG
    );

    assert.equal(result.action, 'reload');
    assert.equal(result.reason, 'complete');
    assert.equal(result.state.passComplete, true);
    assert.equal(result.state.cursor, 200);
});

test('a false complete flag never reloads and a complete flag with a wrong cursor is refused', () => {
    const unfinished = decideStep(
        previous({ cursor: 150 }),
        http(200, JSON.stringify(checked({ cursor: 200, pass_complete: false }))),
        CONFIG
    );
    assert.equal(unfinished.action, 'stop');
    assert.equal(unfinished.reason, 'invalid_response');

    const lie = decideStep(
        previous({ cursor: 150 }),
        http(200, JSON.stringify(checked({ cursor: 150, pass_complete: true }))),
        CONFIG
    );
    assert.equal(lie.action, 'stop');
    assert.equal(lie.reason, 'invalid_response');
});

test('every malformed server answer stops the loop instead of spinning', () => {
    const answers = [
        ['malformed json', http(200, '{not json')],
        ['html login page', http(200, '<!doctype html><html><body>Login</body></html>')],
        ['zero body', http(200, '0')],
        ['minus one body', http(200, '-1')],
        ['json number', http(200, '0')],
        ['json string', http(200, '"0"')],
        ['json list', http(200, '[]')],
        ['empty object', http(200, '{}')],
        ['missing status', http(200, '{"cursor":150,"total":200,"pass_complete":false}')],
        ['unknown status', http(200, '{"status":"weird","cursor":150,"total":200,"pass_complete":false}')],
        ['missing counts', http(200, '{"status":"checked","cursor":150,"total":200,"pass_complete":false}')],
        ['non-integer cursor', http(200, '{"status":"checked","cursor":"150","total":200,"pass_complete":false,"changed":0,"missing":0,"unreadable":0,"skipped":0}')],
        ['negative count', http(200, '{"status":"checked","cursor":150,"total":200,"pass_complete":false,"changed":-1,"missing":0,"unreadable":0,"skipped":0}')],
        ['zero total', http(200, '{"status":"checked","cursor":0,"total":0,"pass_complete":true,"changed":0,"missing":0,"unreadable":0,"skipped":0}')],
        ['http 400 refusal', http(400, '{"status":"invalid_request","cursor":0,"total":0,"pass_complete":false,"changed":0,"missing":0,"unreadable":0,"skipped":0}')],
        ['http 302 redirect page', http(302, '')],
    ];

    for (const [label, answer] of answers) {
        const result = decideStep(previous(), answer, CONFIG);
        assert.equal(result.action, 'stop', label + ' must stop the loop.');
    }

    assert.equal(decideStep(previous(), http(200, '-1'), CONFIG).reason, 'nonce');
});

test('a cursor that does not advance stops the loop', () => {
    const same = decideStep(previous({ cursor: 150 }), http(200, JSON.stringify(checked({ cursor: 150 }))), CONFIG);
    assert.equal(same.action, 'stop');
    assert.equal(same.reason, 'no_progress');

    const backwards = decideStep(previous({ cursor: 150 }), http(200, JSON.stringify(checked({ cursor: 120 }))), CONFIG);
    assert.equal(backwards.action, 'stop');
    assert.equal(backwards.reason, 'no_progress');
});

test('the first step of a new pass may reset the cursor only while it advances', () => {
    const advanced = decideStep(
        previous({ cursor: 200, total: 200, passComplete: true }),
        http(200, JSON.stringify(checked({ cursor: 150, total: 200, pass_complete: false }))),
        CONFIG
    );
    assert.equal(advanced.action, 'step');
    assert.equal(advanced.state.cursor, 150);

    const stuck = decideStep(
        previous({ cursor: 200, total: 200, passComplete: true }),
        http(200, JSON.stringify(checked({ cursor: 0, total: 200, pass_complete: false }))),
        CONFIG
    );
    assert.equal(stuck.action, 'stop');
    assert.equal(stuck.reason, 'no_progress');
});

test('busy, network and 5xx answers retry at most five consecutive times', () => {
    const retryable = [
        ['busy', http(200, JSON.stringify({ status: 'busy', cursor: 0, total: 0, pass_complete: false, changed: 0, missing: 0, unreadable: 0, skipped: 0 })), 'busy'],
        ['network', { kind: 'network' }, 'network'],
        ['http 500', http(500, 'fatal'), 'server_error'],
        ['http 503 html', http(503, '<html>down</html>'), 'server_error'],
    ];

    for (const [label, answer, reason] of retryable) {
        let state = previous({ retries: 0 });
        for (let retry = 1; retry <= 5; retry++) {
            const result = decideStep(state, answer, CONFIG);
            assert.equal(result.action, 'retry', label + ' retry ' + retry + ' must wait and retry.');
            assert.equal(result.reason, reason);
            assert.equal(result.retries, retry);
            state = previous({ retries: result.retries });
        }

        const exhausted = decideStep(state, answer, CONFIG);
        assert.equal(exhausted.action, 'stop', label + ' must stop on the sixth consecutive failure.');
        assert.equal(exhausted.reason, 'retries_exhausted');
    }
});

test('a successful step resets the consecutive retry count', () => {
    const result = decideStep(previous({ retries: 4 }), http(200, JSON.stringify(checked())), CONFIG);
    assert.equal(result.action, 'step');
    assert.equal(result.state.retries, 0);
});

test('manifest failures, expired nonces and lost permission stop at once', () => {
    for (const status of ['manifest_unavailable', 'manifest_invalid', 'manifest_not_served']) {
        const result = decideStep(
            previous({ retries: 0 }),
            http(200, JSON.stringify({ status: status, cursor: 0, total: 0, pass_complete: false, changed: 0, missing: 0, unreadable: 0, skipped: 0 })),
            CONFIG
        );
        assert.equal(result.action, 'stop', status + ' must stop at once.');
        assert.equal(result.reason, status);
    }

    const nonce = decideStep(
        previous({ retries: 0 }),
        http(403, JSON.stringify({ status: 'invalid_nonce', cursor: 0, total: 0, pass_complete: false, changed: 0, missing: 0, unreadable: 0, skipped: 0 })),
        CONFIG
    );
    assert.equal(nonce.action, 'stop');
    assert.equal(nonce.reason, 'nonce');

    const permission = decideStep(
        previous({ retries: 0 }),
        http(403, JSON.stringify({ status: 'forbidden', cursor: 0, total: 0, pass_complete: false, changed: 0, missing: 0, unreadable: 0, skipped: 0 })),
        CONFIG
    );
    assert.equal(permission.action, 'stop');
    assert.equal(permission.reason, 'permission');

    const legacyNonce = decideStep(previous({ retries: 0 }), http(200, '-1'), CONFIG);
    assert.equal(legacyNonce.action, 'stop');
    assert.equal(legacyNonce.reason, 'nonce');
});

test('server-side storage failure statuses stop with their own failure reason', () => {
    const result = decideStep(
        previous({ retries: 0 }),
        http(200, JSON.stringify({ status: 'not_recorded', cursor: 0, total: 0, pass_complete: false, changed: 0, missing: 0, unreadable: 0, skipped: 0 })),
        CONFIG
    );
    assert.equal(result.action, 'stop');
    assert.equal(result.reason, 'server_failed');
});

const FAKE_STRINGS = {
    progress: '%1$d of %2$d files',
    findings: 'findings %1$d %2$d %3$d %4$d',
    statusRunning: 'running',
    statusRetrying: 'retry',
    statusStopping: 'stopping',
    statusStopped: 'stopped',
    stop: 'Stop',
    manifestUnavailable: 'manifest unavailable',
    manifestInvalid: 'manifest invalid',
    manifestNotServed: 'manifest not served',
    sessionExpired: 'session expired',
    permissionDenied: 'permission denied',
    invalidResponse: 'invalid response',
    noProgress: 'no progress',
    retriesExhausted: 'retries exhausted',
    serverFailed: 'server failed'
};

function busyBody() {
    return JSON.stringify({
        status: 'busy', cursor: 0, total: 0, pass_complete: false,
        changed: 0, missing: 0, unreadable: 0, skipped: 0
    });
}

function checkedBody(cursor, overrides) {
    return JSON.stringify(Object.assign({
        status: 'checked', cursor: cursor, total: 200, pass_complete: false,
        changed: 0, missing: 0, unreadable: 0, skipped: 0
    }, overrides || {}));
}

function jsonResponse(status, body) {
    return {
        status: status,
        text: function () { return Promise.resolve(body); }
    };
}

function deferred() {
    let resolve;
    let reject;
    const promise = new Promise(function (res, rej) {
        resolve = res;
        reject = rej;
    });
    return { promise: promise, resolve: resolve, reject: reject };
}

function createBrowser(options) {
    const settings = options || {};
    const timers = [];
    let now = 0;
    let nextTimerId = 1;
    const fetchCalls = [];
    const controllers = [];
    const reloadCalls = [];
    const historyCalls = [];
    const focusHistory = [];
    const elements = [];
    let form;

    function FakeElement(tag) {
        this.tagName = String(tag).toUpperCase();
        this.className = '';
        this.id = '';
        this.type = '';
        this.disabled = false;
        this.attributes = {};
        this.children = [];
        this.parentNode = null;
        this.listeners = {};
        this._textContent = '';
        this.textContentWrites = [];
        this.style = {};
        elements.push(this);
    }

    Object.defineProperty(FakeElement.prototype, 'textContent', {
        get: function () { return this._textContent; },
        set: function (value) {
            this._textContent = String(value);
            this.textContentWrites.push(this._textContent);
        }
    });
    Object.defineProperty(FakeElement.prototype, 'nextSibling', {
        get: function () {
            if (!this.parentNode) {
                return null;
            }
            const index = this.parentNode.children.indexOf(this);
            return index >= 0 && index + 1 < this.parentNode.children.length
                ? this.parentNode.children[index + 1]
                : null;
        }
    });
    FakeElement.prototype.setAttribute = function (name, value) {
        this.attributes[name] = String(value);
    };
    FakeElement.prototype.getAttribute = function (name) {
        return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
    };
    FakeElement.prototype.appendChild = function (child) {
        child.parentNode = this;
        this.children.push(child);
        return child;
    };
    FakeElement.prototype.insertBefore = function (child, reference) {
        child.parentNode = this;
        if (!reference) {
            this.children.push(child);
            return child;
        }
        const index = this.children.indexOf(reference);
        if (index < 0) {
            this.children.push(child);
        } else {
            this.children.splice(index, 0, child);
        }
        return child;
    };
    FakeElement.prototype.addEventListener = function (type, listener) {
        this.listeners[type] = this.listeners[type] || [];
        this.listeners[type].push(listener);
    };
    FakeElement.prototype.fire = function (type, event) {
        const listeners = this.listeners[type] || [];
        listeners.forEach(function (listener) { listener(event || {}); });
    };
    FakeElement.prototype.focus = function () {
        doc.activeElement = this;
        focusHistory.push(this);
    };
    FakeElement.prototype.querySelector = function (selector) {
        if (selector === '[type="submit"]') {
            return this.children.find(function (child) { return child.type === 'submit'; }) || null;
        }
        return null;
    };

    const body = new FakeElement('body');
    const doc = {
        readyState: 'complete',
        activeElement: body,
        createElement: function (tag) { return new FakeElement(tag); },
        querySelector: function (selector) {
            return selector === '[data-bastion-core-integrity-form]' ? form : null;
        }
    };

    function FakeAbortController() {
        this.aborted = false;
        this.signal = {};
        controllers.push(this);
    }
    FakeAbortController.prototype.abort = function () {
        this.aborted = true;
    };

    const root = {
        document: doc,
        bastionCoreIntegrity: {
            ajaxUrl: 'https://example.test/wp-admin/admin-ajax.php',
            action: 'bastion_security_wp_core_integrity_step',
            nonce: 'nonce',
            retryDelayMs: settings.retryDelayMs !== undefined ? settings.retryDelayMs : 1000,
            maxRetries: settings.maxRetries !== undefined ? settings.maxRetries : 5,
            strings: Object.assign({}, FAKE_STRINGS, settings.strings || {}),
            initial: Object.assign({
                cursor: 0, total: 200, passComplete: false,
                changed: 0, missing: 0, unreadable: 0, skipped: 0
            }, settings.initial || {})
        },
        location: {
            href: settings.href || 'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=integrity#bastion-core-integrity',
            reload: function () { reloadCalls.push(root.location.href); }
        },
        history: {
            replaceState: function (state, title, url) {
                historyCalls.push(url);
                root.location.href = url;
            }
        },
        AbortController: FakeAbortController,
        fetch: function (url, args) {
            const call = { url: url, args: args, index: fetchCalls.length };
            fetchCalls.push(call);
            return settings.fetch(call, fetchCalls.length);
        },
        setTimeout: function (fn, delay) {
            const timer = {
                id: nextTimerId++,
                fn: fn,
                time: now + Math.max(0, delay || 0),
                cleared: false
            };
            timers.push(timer);
            return timer.id;
        },
        clearTimeout: function (id) {
            const timer = timers.find(function (candidate) { return candidate.id === id; });
            if (timer) {
                timer.cleared = true;
            }
        }
    };

    form = new FakeElement('form');
    const submit = new FakeElement('button');
    submit.type = 'submit';
    form.appendChild(submit);
    const parent = new FakeElement('div');
    parent.appendChild(form);

    init(root);

    const stopButton = elements.find(function (element) {
        return element.tagName === 'BUTTON' && element !== submit;
    });
    const progress = elements.find(function (element) { return element.tagName === 'PROGRESS'; });
    const statusText = elements.find(function (element) {
        return element.className === 'bastion-core-integrity-run-status';
    });

    doc.activeElement = settings.activeElement === 'submit'
        ? submit
        : (settings.activeElement === 'stop' ? stopButton : body);

    function advanceTime(ms) {
        const target = now + ms;
        while (true) {
            let due = null;
            for (const timer of timers) {
                if (timer.cleared) {
                    continue;
                }
                if (timer.time <= target && (due === null || timer.time < due.time || (timer.time === due.time && timer.id < due.id))) {
                    due = timer;
                }
            }
            if (due === null) {
                break;
            }
            due.cleared = true;
            now = due.time;
            due.fn();
        }
        now = target;
    }

    async function flush() {
        for (let i = 0; i < 60; i++) {
            await Promise.resolve();
        }
    }

    return {
        root: root,
        doc: doc,
        body: body,
        form: form,
        submit: submit,
        stopButton: stopButton,
        progress: progress,
        statusText: statusText,
        fetchCalls: fetchCalls,
        controllers: controllers,
        reloadCalls: reloadCalls,
        historyCalls: historyCalls,
        advanceTime: advanceTime,
        flush: flush,
        submitForm: function () { form.fire('submit', { preventDefault: function () {} }); },
        clickStop: function () { stopButton.fire('click', {}); },
        pendingTimers: function () {
            return timers.filter(function (timer) { return !timer.cleared; });
        },
        focusNames: function () {
            return focusHistory.map(function (element) {
                if (element === stopButton) { return 'stop'; }
                if (element === submit) { return 'submit'; }
                if (element === body) { return 'body'; }
                return element.tagName;
            });
        }
    };
}

test('a second run after exhausted retries gets a full retry allowance', async () => {
    const h = createBrowser({
        fetch: function () { return Promise.resolve(jsonResponse(200, busyBody())); }
    });

    h.submitForm();
    await h.flush();
    for (let i = 0; i < 5; i++) {
        h.advanceTime(1000);
        await h.flush();
    }
    assert.equal(h.fetchCalls.length, 6, 'The first run retries five times and then stops.');
    assert.equal(h.statusText.textContent, 'retries exhausted');
    assert.equal(h.submit.disabled, false);

    h.submitForm();
    await h.flush();
    assert.equal(h.fetchCalls.length, 7);
    assert.equal(h.statusText.textContent, 'retry', 'The second click starts with a fresh retry allowance.');

    for (let i = 0; i < 5; i++) {
        h.advanceTime(1000);
        await h.flush();
    }
    assert.equal(h.fetchCalls.length, 12, 'The second run also gets five retries before stopping.');
    assert.equal(h.statusText.textContent, 'retries exhausted');
});

test('a never-answering request is aborted after 45 seconds and the run ends with bounded retries', async () => {
    const h = createBrowser({
        fetch: function () { return new Promise(function () {}); }
    });

    h.submitForm();
    await h.flush();
    assert.equal(h.fetchCalls.length, 1);
    assert.equal(h.controllers.length, 1);

    h.advanceTime(44999);
    await h.flush();
    assert.equal(h.controllers[0].aborted, false, 'The request is not aborted before 45 s.');
    assert.equal(h.fetchCalls.length, 1);

    h.advanceTime(1);
    await h.flush();
    assert.equal(h.controllers[0].aborted, true, 'The request is aborted at 45 s.');
    assert.equal(h.statusText.textContent, 'retry', 'The abort counts as a network failure and retries.');

    h.advanceTime(6 * 45000 + 10 * 1000);
    await h.flush();
    assert.equal(h.fetchCalls.length, 6);
    assert.equal(h.controllers.filter(function (c) { return c.aborted; }).length, 6);
    assert.equal(h.submit.disabled, false);
    assert.equal(h.statusText.textContent, 'retries exhausted');
    assert.equal(h.pendingTimers().length, 0, 'No timer remains after the run ends.');
});

test('Stop during a hung request gives stopping feedback, abandons after 5 seconds and ignores a late answer', async () => {
    const pending = deferred();
    const h = createBrowser({
        fetch: function () { return pending.promise; },
        activeElement: 'submit'
    });

    h.submitForm();
    await h.flush();
    assert.equal(h.fetchCalls.length, 1);

    h.clickStop();
    assert.equal(h.statusText.textContent, 'stopping', 'Stop gives immediate translated feedback.');
    assert.equal(h.controllers[0].aborted, false, 'Stop does not abort before the bounded wait.');

    h.advanceTime(4999);
    await h.flush();
    assert.equal(h.controllers[0].aborted, false);
    assert.equal(h.statusText.textContent, 'stopping');

    h.advanceTime(1);
    await h.flush();
    assert.equal(h.controllers[0].aborted, true, 'The hung request is abandoned after about 5 s.');
    assert.equal(h.statusText.textContent, 'stopped');
    assert.equal(h.submit.disabled, false);
    assert.equal(h.stopButton.disabled, true);

    const writesBeforeLate = h.statusText.textContentWrites.length;
    pending.resolve(jsonResponse(200, checkedBody(150)));
    await h.flush();
    assert.equal(h.fetchCalls.length, 1, 'No new step starts after Stop.');
    assert.equal(h.progress.value, 0, 'The late answer is ignored.');
    assert.equal(h.statusText.textContent, 'stopped');
    assert.equal(h.statusText.textContentWrites.length, writesBeforeLate);
});

test('a new click after an abandoned step recovers from busy through the normal retries', async () => {
    const pending = deferred();
    let call = 0;
    const h = createBrowser({
        fetch: function () {
            call += 1;
            if (call === 1) {
                return pending.promise;
            }
            if (call === 2) {
                return Promise.resolve(jsonResponse(200, busyBody()));
            }
            return Promise.resolve(jsonResponse(200, checkedBody(200, { pass_complete: true })));
        }
    });

    h.submitForm();
    await h.flush();
    h.clickStop();
    h.advanceTime(5000);
    await h.flush();
    assert.equal(h.statusText.textContent, 'stopped');

    h.submitForm();
    await h.flush();
    assert.equal(h.fetchCalls.length, 2);
    assert.equal(h.statusText.textContent, 'retry', 'The busy answer of the still-held server lock retries.');

    h.advanceTime(1000);
    await h.flush();
    assert.equal(h.fetchCalls.length, 3);
    assert.equal(h.reloadCalls.length, 1);
});

test('focus moves to Stop on start and back to the run button on end only when it was on the leaving control', async () => {
    const failure = JSON.stringify({
        status: 'manifest_unavailable', cursor: 0, total: 0, pass_complete: false,
        changed: 0, missing: 0, unreadable: 0, skipped: 0
    });

    const focused = createBrowser({
        fetch: function () { return Promise.resolve(jsonResponse(200, failure)); },
        activeElement: 'submit'
    });
    focused.submitForm();
    await focused.flush();
    assert.deepEqual(focused.focusNames(), ['stop', 'submit'], 'Focus follows the available control across the run.');
    assert.equal(focused.doc.activeElement, focused.submit);

    const elsewhere = createBrowser({
        fetch: function () { return Promise.resolve(jsonResponse(200, failure)); },
        activeElement: 'body'
    });
    elsewhere.submitForm();
    await elsewhere.flush();
    assert.deepEqual(elsewhere.focusNames(), [], 'Focus elsewhere is never stolen.');
    assert.equal(elsewhere.doc.activeElement, elsewhere.body);
});

test('the reload after completion removes a stale notice parameter from the URL', async () => {
    const href = 'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=integrity&bastion_core_integrity_notice=manifest_unavailable&extra=1#bastion-core-integrity';
    const h = createBrowser({
        href: href,
        fetch: function () {
            return Promise.resolve(jsonResponse(200, checkedBody(200, { pass_complete: true })));
        }
    });

    h.submitForm();
    await h.flush();
    assert.equal(h.reloadCalls.length, 1);
    assert.deepEqual(h.historyCalls, [
        'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=integrity&extra=1#bastion-core-integrity'
    ]);
});

test('the live region does not repeat retry text and announces progress only at quarter milestones', async () => {
    const bodies = [
        busyBody(),
        busyBody(),
        checkedBody(40),
        checkedBody(60),
        checkedBody(70),
        checkedBody(120),
        checkedBody(160),
        checkedBody(200, { pass_complete: true })
    ];
    let index = 0;
    const h = createBrowser({
        fetch: function () { return Promise.resolve(jsonResponse(200, bodies[index++])); }
    });

    h.submitForm();
    await h.flush();
    h.advanceTime(1000);
    await h.flush();
    h.advanceTime(1000);
    await h.flush();

    assert.equal(h.reloadCalls.length, 1);
    const retryWrites = h.statusText.textContentWrites.filter(function (text) { return text === 'retry'; });
    assert.equal(retryWrites.length, 1, 'Consecutive retries do not re-announce the same retry text.');
    const progressWrites = h.statusText.textContentWrites.filter(function (text) { return / files$/.test(text); });
    assert.deepEqual(
        progressWrites,
        ['60 of 200 files', '120 of 200 files', '160 of 200 files'],
        'Progress is announced at quarter milestones, not on every step.'
    );
});
