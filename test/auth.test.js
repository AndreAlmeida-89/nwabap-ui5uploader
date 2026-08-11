'use strict';

const assert = require('assert');
const fs = require('fs');
const Module = require('module');
const path = require('path');
const auth = require('../lib/auth');

const originalModuleLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (request === 'async') {
        return {
            series: function (tasks, callback) {
                callback(null, []);
            },
            whilst: function (test, iteratee, callback) {
                callback(null, null);
            }
        };
    }

    if (request === 'fancy-log') {
        return function () {};
    }

    if (request === 'ansi-colors') {
        return {
            green: function (value) { return value; },
            red: function (value) { return value; },
            cyan: function (value) { return value; },
            yellow: function (value) { return value; },
            blue: function (value) { return value; }
        };
    }

    if (request === 'isbinaryfile') {
        return {
            sync: function () {
                return false;
            }
        };
    }

    if (request === 'unirest') {
        return {
            get: function () { return {}; },
            post: function () { return {}; },
            put: function () { return {}; },
            delete: function () { return {}; }
        };
    }

    if (request === 'xmldoc') {
        return {
            XmlDocument: function () {}
        };
    }

    return originalModuleLoad(request, parent, isMain);
};

const FileStore = require('../lib/filestore');
Module._load = originalModuleLoad;

const tmpFilePath = path.join(__dirname, 'cookie-file-test.txt');

function runTest(name, fn) {
    try {
        fn();
        console.log('ok - ' + name);
    } catch (error) {
        console.error('not ok - ' + name);
        throw error;
    }
}

function createRequestStub() {
    return {
        authCalls: [],
        headersCalls: [],
        queryCalls: [],
        strictSSLCalls: [],
        endCalls: 0,
        auth: function (credentials) {
            this.authCalls.push(credentials);
        },
        headers: function (headers) {
            this.headersCalls.push(headers);
            return this;
        },
        query: function (query) {
            this.queryCalls.push(query);
            return this;
        },
        strictSSL: function (value) {
            this.strictSSLCalls.push(value);
            return this;
        },
        end: function () {
            this.endCalls += 1;
        }
    };
}

runTest('builds cookie header from cookies object', function () {
    const header = auth.resolveCookieHeader({
        auth_mode: 'cookie',
        cookies: {
            MYSAPSSO2: 'value1',
            SAP_SESSIONID_ABC_100: 'value2'
        }
    });

    assert.strictEqual(header, 'MYSAPSSO2=value1; SAP_SESSIONID_ABC_100=value2');
});

runTest('cookie header has priority over cookies object', function () {
    const header = auth.resolveCookieHeader({
        auth_mode: 'cookie',
        cookie_header: 'MYSAPSSO2=value1',
        cookies: {
            MYSAPSSO2: 'ignored'
        }
    });

    assert.strictEqual(header, 'MYSAPSSO2=value1');
});

runTest('accepts cookie authentication with cookie_header', function () {
    const errors = auth.validateAuthOptions({
        auth_mode: 'cookie',
        cookie_header: 'MYSAPSSO2=value1'
    });

    assert.deepStrictEqual(errors, []);
});

runTest('accepts cookie authentication with cookies object', function () {
    const errors = auth.validateAuthOptions({
        auth_mode: 'cookie',
        cookies: {
            MYSAPSSO2: 'value1'
        }
    });

    assert.deepStrictEqual(errors, []);
});

runTest('rejects cookie authentication without cookies', function () {
    const errors = auth.validateAuthOptions({
        auth_mode: 'cookie'
    });

    assert.deepStrictEqual(errors, ["Cookie authentication requires either 'cookie_header' or 'cookies' configuration."]);
});

runTest('keeps basic authentication validation unchanged', function () {
    const errors = auth.validateAuthOptions({
        auth_mode: 'basic',
        conn_user: 'upload',
        conn_password: 'secret'
    });

    assert.deepStrictEqual(errors, []);
});

runTest('does not generate basic auth headers in cookie mode', function () {
    const fileStore = new FileStore({
        conn: {
            server: 'https://sap.company.com',
            useStrictSSL: true
        },
        auth_mode: 'cookie',
        cookie_header: 'MYSAPSSO2=value1; SAP_SESSIONID_ABC_100=value2',
        ui5: {}
    });

    const request = createRequestStub();

    fileStore._sendRequest(request, function () {});

    assert.strictEqual(request.authCalls.length, 0);
    assert.strictEqual(request.headersCalls.length > 0, true);
    assert.deepStrictEqual(request.headersCalls[0], {
        Cookie: 'MYSAPSSO2=value1; SAP_SESSIONID_ABC_100=value2'
    });
    assert.strictEqual(request.strictSSLCalls[0], true);
    assert.strictEqual(request.endCalls, 1);
});

runTest('still generates basic auth credentials in basic mode', function () {
    const fileStore = new FileStore({
        conn: {
            server: 'https://sap.company.com',
            useStrictSSL: true
        },
        auth: {
            user: 'upload',
            pwd: 'secret'
        },
        ui5: {}
    });

    const request = createRequestStub();

    fileStore._sendRequest(request, function () {});

    assert.deepStrictEqual(request.authCalls[0], {
        user: 'upload',
        pass: 'secret'
    });
    assert.strictEqual(request.headersCalls.length, 0);
    assert.strictEqual(request.endCalls, 1);
});

fs.writeFileSync(tmpFilePath, [
    '# Netscape HTTP Cookie File',
    'sap.company.com\tTRUE\t/\tFALSE\t0\tMYSAPSSO2\tvalue1',
    'sap.company.com\tTRUE\t/\tFALSE\t0\tSAP_SESSIONID_ABC_100\tvalue2'
].join('\n'));

runTest('supports cookie files', function () {
    const header = auth.resolveCookieHeader({
        auth_mode: 'cookie',
        cookie_file: tmpFilePath
    });

    assert.strictEqual(header, 'MYSAPSSO2=value1; SAP_SESSIONID_ABC_100=value2');
});

fs.unlinkSync(tmpFilePath);