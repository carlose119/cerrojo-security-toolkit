(function (root, factory) {
    'use strict';
    var api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.BastionCoreIntegrity = api;
        if (typeof root.document !== 'undefined') {
            if (root.document.readyState === 'loading') {
                root.document.addEventListener('DOMContentLoaded', function () {
                    api.init(root);
                });
            } else {
                api.init(root);
            }
        }
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    var REQUEST_TIMEOUT_MS = 45000;
    var STOP_GRACE_MS = 5000;

    function isInteger(value) {
        return typeof value === 'number' && isFinite(value) && Math.floor(value) === value;
    }

    function isPlainObject(value) {
        return value !== null && typeof value === 'object' && !Array.isArray(value);
    }

    function previousValue(previous, key, fallback) {
        return previous && previous[key] !== undefined ? previous[key] : fallback;
    }

    function retryCount(previous) {
        var count = previousValue(previous, 'retries', 0);
        return isInteger(count) && count >= 0 ? count : 0;
    }

    function stop(reason, previous) {
        return { action: 'stop', reason: reason, retries: retryCount(previous) };
    }

    function retryOrExhausted(previous, reason, config) {
        var maxRetries = config && isInteger(config.maxRetries) && config.maxRetries >= 0 ? config.maxRetries : 5;
        var retries = retryCount(previous);
        if (retries >= maxRetries) {
            return { action: 'stop', reason: 'retries_exhausted', retries: retries };
        }

        return { action: 'retry', reason: reason, retries: retries + 1 };
    }

    function parseJsonObject(body) {
        if (typeof body !== 'string') {
            return null;
        }

        var trimmed = body.trim();
        if (trimmed === '') {
            return null;
        }

        try {
            var parsed = JSON.parse(trimmed);
            return isPlainObject(parsed) ? parsed : null;
        } catch (error) {
            return null;
        }
    }

    function acceptedState(data, passComplete) {
        return {
            cursor: data.cursor,
            total: data.total,
            passComplete: passComplete,
            retries: 0,
            changed: data.changed,
            missing: data.missing,
            unreadable: data.unreadable,
            skipped: data.skipped
        };
    }

    function decideStep(previous, outcome, config) {
        if (!isPlainObject(outcome)) {
            return stop('invalid_response', previous);
        }

        if (outcome.kind === 'network') {
            return retryOrExhausted(previous, 'network', config);
        }

        if (outcome.kind !== 'http' || !isInteger(outcome.status)) {
            return stop('invalid_response', previous);
        }

        var status = outcome.status;
        var body = typeof outcome.body === 'string' ? outcome.body : '';

        if (status >= 500) {
            return retryOrExhausted(previous, 'server_error', config);
        }

        if (body.trim() === '-1') {
            return stop('nonce', previous);
        }

        var data = parseJsonObject(body);

        if (status === 401 || status === 403) {
            if (data && data.status === 'invalid_nonce') {
                return stop('nonce', previous);
            }

            return stop('permission', previous);
        }

        if (status < 200 || status >= 300 || !data) {
            return stop('invalid_response', previous);
        }

        var apiStatus = data.status;
        if (typeof apiStatus !== 'string') {
            return stop('invalid_response', previous);
        }

        if (apiStatus === 'busy') {
            return retryOrExhausted(previous, 'busy', config);
        }

        if (apiStatus === 'manifest_unavailable' || apiStatus === 'manifest_invalid' || apiStatus === 'manifest_not_served') {
            return stop(apiStatus, previous);
        }

        if (apiStatus === 'invalid_nonce') {
            return stop('nonce', previous);
        }

        if (apiStatus === 'forbidden') {
            return stop('permission', previous);
        }

        if (apiStatus === 'not_recorded' || apiStatus === 'verify_failed') {
            return stop('server_failed', previous);
        }

        if (apiStatus !== 'checked') {
            return stop('invalid_response', previous);
        }

        var cursor = data.cursor;
        var total = data.total;
        var passComplete = data.pass_complete;
        var counts = ['changed', 'missing', 'unreadable', 'skipped'];

        if (!isInteger(cursor) || cursor < 0 || !isInteger(total) || total <= 0 || cursor > total) {
            return stop('invalid_response', previous);
        }

        if (typeof passComplete !== 'boolean') {
            return stop('invalid_response', previous);
        }

        for (var index = 0; index < counts.length; index += 1) {
            var count = data[counts[index]];
            if (!isInteger(count) || count < 0) {
                return stop('invalid_response', previous);
            }
        }

        if (passComplete) {
            if (cursor !== total) {
                return stop('invalid_response', previous);
            }

            return { action: 'reload', reason: 'complete', state: acceptedState(data, true) };
        }

        if (cursor >= total) {
            return stop('invalid_response', previous);
        }

        var previousCursor = previousValue(previous, 'cursor', 0);
        var previousTotal = previousValue(previous, 'total', 0);
        var previousComplete = previousValue(previous, 'passComplete', false) === true;
        var newPass = previousComplete || (isInteger(previousTotal) && previousTotal > 0 && total !== previousTotal);
        var advanced = newPass
            ? cursor > 0
            : (isInteger(previousCursor) && cursor > previousCursor);

        if (!advanced) {
            return stop('no_progress', previous);
        }

        return { action: 'step', reason: 'advanced', state: acceptedState(data, false) };
    }

    function formatTemplate(template, values) {
        return String(template).replace(/%(\d+)\$d/g, function (match, index) {
            var position = parseInt(index, 10) - 1;
            return position >= 0 && position < values.length ? String(values[position]) : match;
        });
    }

    function integerOr(value, fallback) {
        return isInteger(value) && value >= 0 ? value : fallback;
    }

    function withoutNoticeParameter(href) {
        if (typeof href !== 'string' || href === '') {
            return href;
        }

        var hashIndex = href.indexOf('#');
        var beforeHash = hashIndex >= 0 ? href.slice(0, hashIndex) : href;
        var hash = hashIndex >= 0 ? href.slice(hashIndex) : '';
        var queryIndex = beforeHash.indexOf('?');
        if (queryIndex < 0) {
            return href;
        }

        var base = beforeHash.slice(0, queryIndex);
        var kept = [];
        var parts = beforeHash.slice(queryIndex + 1).split('&');
        for (var index = 0; index < parts.length; index += 1) {
            var part = parts[index];
            if (part === '') {
                continue;
            }
            var equals = part.indexOf('=');
            var name = equals >= 0 ? part.slice(0, equals) : part;
            if (name === 'bastion_core_integrity_notice') {
                continue;
            }
            kept.push(part);
        }

        return base + (kept.length > 0 ? '?' + kept.join('&') : '') + hash;
    }

    function init(root) {
        if (!root || !root.document) {
            return;
        }

        var doc = root.document;
        var config = root.bastionCoreIntegrity;
        if (!isPlainObject(config) || !isPlainObject(config.strings) || typeof config.ajaxUrl !== 'string'
            || typeof config.action !== 'string' || typeof config.nonce !== 'string') {
            return;
        }

        var form = doc.querySelector('[data-bastion-core-integrity-form]');
        if (!form) {
            return;
        }

        var strings = config.strings;
        var initial = isPlainObject(config.initial) ? config.initial : {};
        var state = {
            cursor: integerOr(initial.cursor, 0),
            total: integerOr(initial.total, 0),
            passComplete: initial.passComplete === true,
            retries: 0,
            changed: integerOr(initial.changed, 0),
            missing: integerOr(initial.missing, 0),
            unreadable: integerOr(initial.unreadable, 0),
            skipped: integerOr(initial.skipped, 0)
        };

        var container = doc.createElement('div');
        container.className = 'bastion-core-integrity-progress';

        var progress = doc.createElement('progress');
        var progressText = doc.createElement('span');
        progressText.className = 'bastion-core-integrity-progress-text';
        progressText.id = 'bastion-core-integrity-run-progress-text';
        progress.setAttribute('aria-labelledby', progressText.id);

        var findingsText = doc.createElement('p');
        findingsText.className = 'bastion-card-subtitle';

        var statusText = doc.createElement('p');
        statusText.className = 'bastion-core-integrity-run-status';
        statusText.setAttribute('role', 'status');
        statusText.setAttribute('aria-live', 'polite');

        var stopButton = doc.createElement('button');
        stopButton.type = 'button';
        stopButton.className = 'button';
        stopButton.textContent = typeof strings.stop === 'string' ? strings.stop : '';
        stopButton.disabled = true;

        container.appendChild(progress);
        container.appendChild(progressText);
        container.appendChild(findingsText);
        container.appendChild(statusText);
        container.appendChild(stopButton);

        if (form.parentNode) {
            form.parentNode.insertBefore(container, form.nextSibling);
        }

        var submit = form.querySelector('[type="submit"]');
        var running = false;
        var stopRequested = false;
        var timerId = null;
        var stopTimerId = null;
        var activeRequest = null;
        var lastMilestone = 0;

        function render() {
            progress.max = state.total > 0 ? state.total : 1;
            progress.value = state.cursor;
            progressText.textContent = formatTemplate(strings.progress, [state.cursor, state.total]);
            findingsText.textContent = formatTemplate(strings.findings, [state.changed, state.missing, state.unreadable, state.skipped]);
        }

        function setStatus(message) {
            if (typeof message !== 'string' || message === '') {
                return;
            }
            if (statusText.textContent === message) {
                return;
            }
            statusText.textContent = message;
        }

        function setRunning(value) {
            if (running === value) {
                return;
            }
            var active = doc.activeElement;
            var losing = value ? submit : stopButton;
            var gaining = value ? stopButton : submit;
            var moveFocus = losing !== null && active === losing;
            running = value;
            stopButton.disabled = !value;
            if (submit) {
                submit.disabled = value;
            }
            if (moveFocus && gaining && typeof gaining.focus === 'function') {
                gaining.focus();
            }
        }

        function clearRetryTimer() {
            if (timerId !== null) {
                root.clearTimeout(timerId);
                timerId = null;
            }
        }

        function clearStopTimer() {
            if (stopTimerId !== null) {
                root.clearTimeout(stopTimerId);
                stopTimerId = null;
            }
        }

        function clearRequestTimeout(request) {
            if (request && request.timeoutId !== null) {
                root.clearTimeout(request.timeoutId);
                request.timeoutId = null;
            }
        }

        function abandonRequest(request) {
            if (!request || request.abandoned) {
                return;
            }
            request.abandoned = true;
            request.settled = true;
            clearRequestTimeout(request);
            if (request.controller && typeof request.controller.abort === 'function') {
                try {
                    request.controller.abort();
                } catch (error) {
                    // The abandoned answer is ignored either way.
                }
            }
            if (activeRequest === request) {
                activeRequest = null;
            }
        }

        function finishStop(message) {
            clearRetryTimer();
            clearStopTimer();
            if (activeRequest !== null) {
                abandonRequest(activeRequest);
            }
            state.retries = 0;
            stopRequested = false;
            setRunning(false);
            setStatus(message);
        }

        function stopMessage(reason) {
            if (reason === 'manifest_unavailable') {
                return strings.manifestUnavailable;
            }
            if (reason === 'manifest_invalid') {
                return strings.manifestInvalid;
            }
            if (reason === 'manifest_not_served') {
                return strings.manifestNotServed;
            }
            if (reason === 'nonce') {
                return strings.sessionExpired;
            }
            if (reason === 'permission') {
                return strings.permissionDenied;
            }
            if (reason === 'no_progress') {
                return strings.noProgress;
            }
            if (reason === 'retries_exhausted') {
                return strings.retriesExhausted;
            }
            if (reason === 'server_failed') {
                return strings.serverFailed;
            }
            return strings.invalidResponse;
        }

        function announceMilestone() {
            if (state.total <= 0) {
                return;
            }
            var milestone = Math.floor((state.cursor / state.total) * 4);
            if (milestone <= lastMilestone) {
                return;
            }
            lastMilestone = milestone;
            if (milestone > 0 && milestone < 4) {
                setStatus(formatTemplate(strings.progress, [state.cursor, state.total]));
            }
        }

        function reloadToResult() {
            clearRetryTimer();
            clearStopTimer();
            setRunning(false);
            statusText.textContent = '';
            var location = root.location;
            if (!location) {
                return;
            }
            var href = typeof location.href === 'string' ? location.href : '';
            var cleaned = withoutNoticeParameter(href);
            if (cleaned !== href && root.history && typeof root.history.replaceState === 'function') {
                root.history.replaceState(null, '', cleaned);
            }
            if (typeof location.reload === 'function') {
                location.reload();
            }
        }

        function handleOutcome(outcome) {
            var decision = decideStep(state, outcome, { maxRetries: config.maxRetries });
            if (decision.action === 'reload') {
                state = decision.state;
                render();
                reloadToResult();
                return;
            }
            if (decision.action === 'step') {
                var startingNewPass = state.passComplete === true || (state.total > 0 && decision.state.total !== state.total);
                state = decision.state;
                if (startingNewPass) {
                    lastMilestone = 0;
                }
                render();
                if (stopRequested) {
                    finishStop(strings.statusStopped);
                    return;
                }
                if (statusText.textContent === strings.statusRetrying) {
                    setStatus(strings.statusRunning);
                }
                announceMilestone();
                sendStep();
                return;
            }
            if (decision.action === 'retry') {
                if (stopRequested) {
                    finishStop(strings.statusStopped);
                    return;
                }
                state.retries = decision.retries;
                setStatus(strings.statusRetrying);
                var delay = integerOr(config.retryDelayMs, 1000);
                timerId = root.setTimeout(sendStep, delay);
                return;
            }
            finishStop(stopMessage(decision.reason));
        }

        function sendStep() {
            timerId = null;
            if (stopRequested) {
                finishStop(strings.statusStopped);
                return;
            }
            if (activeRequest !== null) {
                return;
            }

            var body = 'action=' + encodeURIComponent(config.action) + '&nonce=' + encodeURIComponent(config.nonce);
            var request = {
                controller: typeof root.AbortController === 'function' ? new root.AbortController() : null,
                timeoutId: null,
                settled: false,
                abandoned: false
            };
            activeRequest = request;
            request.timeoutId = root.setTimeout(function () {
                if (request.settled || request.abandoned) {
                    return;
                }
                request.timeoutId = null;
                request.settled = true;
                if (request.controller && typeof request.controller.abort === 'function') {
                    try {
                        request.controller.abort();
                    } catch (error) {
                        // The request is still treated as a network failure.
                    }
                }
                if (activeRequest === request) {
                    activeRequest = null;
                }
                if (stopRequested) {
                    finishStop(strings.statusStopped);
                } else {
                    handleOutcome({ kind: 'network' });
                }
            }, REQUEST_TIMEOUT_MS);

            var options = {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
                body: body
            };
            if (request.controller) {
                options.signal = request.controller.signal;
            }

            var pending;
            try {
                pending = root.fetch(config.ajaxUrl, options);
            } catch (error) {
                if (request.abandoned || request.settled || activeRequest !== request) {
                    return;
                }
                clearRequestTimeout(request);
                request.settled = true;
                activeRequest = null;
                handleOutcome({ kind: 'network' });
                return;
            }

            Promise.resolve(pending).then(function (response) {
                if (request.abandoned || request.settled || activeRequest !== request) {
                    return null;
                }
                return response.text().then(function (text) {
                    if (request.abandoned || request.settled || activeRequest !== request) {
                        return null;
                    }
                    return { kind: 'http', status: response.status, body: text };
                });
            }).then(function (outcome) {
                if (outcome === null) {
                    return;
                }
                if (request.abandoned || request.settled || activeRequest !== request) {
                    return;
                }
                clearRequestTimeout(request);
                request.settled = true;
                activeRequest = null;
                handleOutcome(outcome);
            }).catch(function () {
                if (request.abandoned || request.settled || activeRequest !== request) {
                    return;
                }
                clearRequestTimeout(request);
                request.settled = true;
                activeRequest = null;
                handleOutcome({ kind: 'network' });
            });
        }

        render();

        form.addEventListener('submit', function (event) {
            if (event && typeof event.preventDefault === 'function') {
                event.preventDefault();
            }
            if (running) {
                return;
            }
            stopRequested = false;
            state.retries = 0;
            lastMilestone = state.passComplete
                ? 0
                : (state.total > 0 ? Math.floor((state.cursor / state.total) * 4) : 0);
            setRunning(true);
            setStatus(strings.statusRunning);
            sendStep();
        });

        stopButton.addEventListener('click', function () {
            if (!running || stopRequested) {
                return;
            }
            stopRequested = true;
            setStatus(strings.statusStopping);
            if (timerId !== null) {
                finishStop(strings.statusStopped);
                return;
            }
            if (activeRequest === null) {
                finishStop(strings.statusStopped);
                return;
            }
            clearStopTimer();
            stopTimerId = root.setTimeout(function () {
                stopTimerId = null;
                if (!running) {
                    return;
                }
                if (activeRequest !== null) {
                    abandonRequest(activeRequest);
                }
                finishStop(strings.statusStopped);
            }, STOP_GRACE_MS);
        });
    }

    return {
        decideStep: decideStep,
        formatTemplate: formatTemplate,
        init: init
    };
}));
