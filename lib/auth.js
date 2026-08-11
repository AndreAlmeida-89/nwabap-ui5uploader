'use strict';

var fs = require('fs');

var AUTH_MODE = {
    basic: 'basic',
    cookie: 'cookie'
};

function normalizeAuthMode(authMode) {
    if (!authMode) {
        return AUTH_MODE.basic;
    }

    return String(authMode).toLowerCase();
}

function createCookieHeaderFromObject(cookies) {
    if (!cookies || typeof cookies !== 'object' || Array.isArray(cookies)) {
        return null;
    }

    var aCookiePairs = Object.keys(cookies).map(function (sCookieName) {
        return sCookieName + '=' + cookies[sCookieName];
    }).filter(function (sCookiePair) {
        return sCookiePair.indexOf('=undefined') === -1 && sCookiePair.indexOf('=null') === -1;
    });

    if (aCookiePairs.length === 0) {
        return null;
    }

    return aCookiePairs.join('; ');
}

function createCookieHeaderFromFile(cookieFile) {
    if (!cookieFile) {
        return null;
    }

    var sContent = fs.readFileSync(cookieFile, 'utf8');
    var aCookiePairs = sContent.split(/\r?\n/).reduce(function (aAcc, sLine) {
        if (!sLine || sLine.charAt(0) === '#') {
            return aAcc;
        }

        var aColumns = sLine.split('\t');
        if (aColumns.length < 7) {
            return aAcc;
        }

        if (aColumns[5] && aColumns[6]) {
            aAcc.push(aColumns[5] + '=' + aColumns[6]);
        }

        return aAcc;
    }, []);

    if (aCookiePairs.length === 0) {
        return null;
    }

    return aCookiePairs.join('; ');
}

function resolveCookieHeader(options) {
    if (!options) {
        return null;
    }

    if (options.cookie_header) {
        return String(options.cookie_header).trim();
    }

    var sCookieHeader = createCookieHeaderFromObject(options.cookies);
    if (sCookieHeader) {
        return sCookieHeader;
    }

    try {
        return createCookieHeaderFromFile(options.cookie_file);
    } catch (oError) {
        return null;
    }
}

function isCookieAuth(options) {
    return normalizeAuthMode(options && options.auth_mode) === AUTH_MODE.cookie;
}

function validateAuthOptions(options) {
    var aErrors = [];
    var sAuthMode = normalizeAuthMode(options && options.auth_mode);

    if (sAuthMode !== AUTH_MODE.basic && sAuthMode !== AUTH_MODE.cookie) {
        aErrors.push("Unsupported auth_mode. Supported values are 'basic' and 'cookie'.");
        return aErrors;
    }

    if (sAuthMode === AUTH_MODE.cookie) {
        if (!resolveCookieHeader(options)) {
            aErrors.push("Cookie authentication requires either 'cookie_header' or 'cookies' configuration.");
        }

        return aErrors;
    }

    if (!options || !options.conn_user || !options.conn_password) {
        aErrors.push('Define both a username and password.');
    }

    return aErrors;
}

function getCookieAuthInformation() {
    return [
        'Cookie authentication enabled',
        'Configured cookies: ********'
    ];
}

exports.AUTH_MODE = AUTH_MODE;
exports.normalizeAuthMode = normalizeAuthMode;
exports.resolveCookieHeader = resolveCookieHeader;
exports.isCookieAuth = isCookieAuth;
exports.validateAuthOptions = validateAuthOptions;
exports.getCookieAuthInformation = getCookieAuthInformation;