/**
 * Extracted Reference: RoPlay Gepard Bypass Logic
 *
 * Source: Beautified RoPlay web client (`testbypass.js`, pretty-printed copy of `RoPlay.js`).
 * Scope:  ONLY the Gepard/RoPlay packet definitions, hash routine, and login/map hooks
 *         (~120 lines extracted from a 353,965-line / 16.5 MB bundle; all unrelated UI/web
 *         code and secrets omitted).
 *
 * Why this file exists:
 *   Demonstrates verbatim why Gepard-protected servers that support RoPlay do not require
 *   running `gepard.dll`: the server accepts `0x0825` (Classic 66 B or Modern 8 B) and
 *   `0x0AF5` (`ROPLAY_IDENTIFY`) directly on the game TCP ports.
 */

/* ============================================================================
 * 1. Packet Definitions (0x4753 SC_GEPARD_INIT, 0x0AF5 ROPLAY_IDENTIFY, 0x0825)
 * ============================================================================ */

PACKET['ROPLAY'] = {
    'MAP_FLAG_MAGIC': 0x524f504c // ASCII "ROPL"
};

// S->C 0x4753 (36 bytes / 0x24): Gepard Init sent by Login server after 0x0064
PACKET['SC']['GEPARD_INIT'] = function PACKET_SC_GEPARD_INIT(fp, end) {
    this['packetSize']     = fp['readUShort'](); // [2:4]   0x0024 (36)
    this['sendSessionKey'] = fp['readUShort'](); // [4:6]
    this['recvSessionKey'] = fp['readUShort'](); // [6:8]
    this['syncSessionKey'] = fp['readUShort'](); // [8:10]
    this['dataHash']       = fp['readULong']();  // [10:14]
    this['startTick']      = fp['readUInt64'](); // [14:22] -> fed into challengeHash
    this['serverType']     = fp['readUShort'](); // [22:24]
    this['licenseId']      = fp['readULong']();  // [24:28]
    this['codeVersion']    = fp['readULong']();  // [28:32]
    this['packetVer']      = fp['readULong']();  // [32:36]
};
PACKET['SC']['GEPARD_INIT']['size'] = 0x24;

// C->S 0x0AF5 (8 bytes): Map-server RoPlay identification (sent on connect + on accept)
PACKET['CA']['ROPLAY_IDENTIFY'] = function PACKET_CA_ROPLAY_IDENTIFY() {};
PACKET['CA']['ROPLAY_IDENTIFY']['prototype']['build'] = function () {
    var pkt_len = 0x8;
    var pkt_buf = new BinaryWriter(pkt_len);
    pkt_buf['writeShort'](0xaf5);
    pkt_buf['writeShort'](pkt_len);
    pkt_buf['writeULong'](PACKET['ROPLAY']['MAP_FLAG_MAGIC']); // 0x524F504C
    return pkt_buf;
};

// C->S 0x0825 (8 bytes): Modern Gepard-RoPlay bypass packet
PACKET['CA']['LOGIN_PACKET_7'] = function PACKET_CA_LOGIN_PACKET_7() {
    this['challengeHash'] = 0x0;
};
PACKET['CA']['LOGIN_PACKET_7']['prototype']['build'] = function () {
    var pkt_len = 0x2 + 0x2 + 0x4;
    var pkt_buf = new BinaryWriter(pkt_len);
    pkt_buf['writeShort'](0x825);
    pkt_buf['writeShort'](pkt_len);
    pkt_buf['writeULong'](this['challengeHash']);
    return pkt_buf;
};

/* ============================================================================
 * 2. Core/roplay_server — Both Bypass Variants (Classic 66 B vs Modern 8 B)
 * ============================================================================ */

var DATA_HASH_CONST_1           = 0x94fdd838;
var DATA_HASH_CONST_2           = 0x869bef40;
var GEPARD_ROPLAY_MARKER_OFFSET = 0x3c; // offset 60
var GEPARD_ROPLAY_BYPASS_LEN    = 0x42; // 66 bytes

function toU32(n) {
    return n >>> 0x0;
}

function gepardRoplayHashChallenge(challenge, tokenKey) {
    var hash = toU32(DATA_HASH_CONST_1);
    var c = toU32(challenge);
    hash = toU32(hash * DATA_HASH_CONST_2 + (c & 0xff));
    hash = toU32(hash * DATA_HASH_CONST_2 + ((c >> 0x8) & 0xff));
    hash = toU32(hash * DATA_HASH_CONST_2 + ((c >> 0x10) & 0xff));
    hash = toU32(hash * DATA_HASH_CONST_2 + ((c >> 0x18) & 0xff));
    for (var i = 0x0; i < tokenKey['length']; ++i) {
        hash = toU32(hash * DATA_HASH_CONST_2 + tokenKey['charCodeAt'](i));
    }
    return hash;
}

function challengeFromGepardInit(pkt) {
    var tick = pkt && pkt['startTick'] != null ? pkt['startTick'] : 0x0;
    return toU32(tick);
}

// Variant A: Classic 66-byte bypass ("roplay" at offset 0x3C)
function sendGepardClassicBypass() {
    var pkt_buf = new BinaryWriter(GEPARD_ROPLAY_BYPASS_LEN);
    pkt_buf['writeShort'](0x825);
    pkt_buf['writeShort'](GEPARD_ROPLAY_BYPASS_LEN);
    pkt_buf['skip'](GEPARD_ROPLAY_MARKER_OFFSET - pkt_buf['offset']);
    pkt_buf['writeBinaryString']('roplay', 0x6);
    Network['send'](pkt_buf['buffer']);
}

// Variant B: Modern 8-byte bypass (hash = 0 if tokenKey is empty)
function sendGepardRoplayAuth(gepardInitPkt) {
    var tokenKey = ROPlayConfig['gepardRoplayTokenKey']
        || (window['ROConfig'] && window['ROConfig']['gepardRoplayTokenKey'])
        || '';
    var pkt = new PACKET['CA']['LOGIN_PACKET_7']();
    if (tokenKey['length'] > 0x0) {
        pkt['challengeHash'] = gepardRoplayHashChallenge(
            challengeFromGepardInit(gepardInitPkt),
            tokenKey
        );
    }
    Network['sendPacket'](pkt);
}

function sendGepardBypassOnLogin(gepardInitPkt) {
    if (!serverHasGepard()) return;
    if (usesGepardClassicPatch()) {
        sendGepardClassicBypass();
        return;
    }
    sendGepardRoplayAuth(gepardInitPkt);
}

function sendGepardBypassOnMap() {
    if (!serverHasGepard()) return;
    if (usesGepardClassicPatch()) {
        sendGepardClassicBypass();
        return;
    }
    Network['sendPacket'](new PACKET['CA']['LOGIN_PACKET_7']());
}

/* ============================================================================
 * 3. Call Sites (LoginEngine.onGepardInit & MapEngine.onConnectionAccepted)
 * ============================================================================ */

function onGepardInit(pkt) {
    var RoPlayServer = require('Core/roplay_server');
    if (!RoPlayServer['serverHasGepard']()) return;
    if (Session['Playing']) return;

    // 1) Send 0x0825 bypass
    RoPlayServer['sendGepardBypassOnLogin'](pkt);
    Session['gepardAuthed'] = true;

    // 2) MUST replay 0x0064 (CA_LOGIN) immediately after 0x0825
    var loginPkt = new PACKET['CA']['LOGIN']();
    loginPkt['ID']         = _loginID;
    loginPkt['Passwd']     = _loginPassword;
    loginPkt['Version']    = parseInt(_server['version'], 10);
    loginPkt['clienttype'] = parseInt(_server['langtype'], 10);
    Network['sendPacket'](loginPkt);
}

function sendRoPlayIdentify() {
    var RoPlayServer = require('Core/roplay_server');
    if (!RoPlayServer['usesRoPlayMapPatch']()) return;
    Network['sendPacket'](new PACKET['CA']['ROPLAY_IDENTIFY']());
}
// MapEngine calls sendRoPlayIdentify() BOTH before 0x0825+0x0436 AND inside onConnectionAccepted().
