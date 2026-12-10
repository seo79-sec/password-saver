export namespace lansync {
	export class DiscoveredPeer {
	    deviceName: string;
	    host: string;
	    port: number;
	    origin: string;
	    mode: string;
	    spaceHint?: string;
	    static createFrom(source: any = {}) {
	        return new DiscoveredPeer(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.deviceName = source["deviceName"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.origin = source["origin"];
	        this.mode = source["mode"];
	        this.spaceHint = source["spaceHint"];
	    }
	}
	export class PairingCandidate {
	    deviceName: string;
	    deviceID: string;
	    fingerprint: string;
	    verificationCode: string;
	    static createFrom(source: any = {}) {
	        return new PairingCandidate(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.deviceName = source["deviceName"];
	        this.deviceID = source["deviceID"];
	        this.fingerprint = source["fingerprint"];
	        this.verificationCode = source["verificationCode"];
	    }
	}

}

export namespace main {
	export class PasswordHistoryItem {
	    password: string;
	    changedAt: number;
	    static createFrom(source: any = {}) {
	        return new PasswordHistoryItem(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.password = source["password"];
	        this.changedAt = source["changedAt"];
	    }
	}
	export class Account {
	    id: string;
	    title: string;
	    login: string;
	    password: string;
	    url?: string;
	    notes?: string;
	    favorite?: boolean;
	    totpSecret?: string;
	    passwordHistory?: PasswordHistoryItem[];
	    updatedAt: number;
	    syncVersion?: string;
	    static createFrom(source: any = {}) {
	        return new Account(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.login = source["login"];
	        this.password = source["password"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.favorite = source["favorite"];
	        this.totpSecret = source["totpSecret"];
	        this.passwordHistory = this.convertValues(source["passwordHistory"], PasswordHistoryItem);
	        this.updatedAt = source["updatedAt"];
	        this.syncVersion = source["syncVersion"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PasswordHistoryMeta {
	    index: number;
	    changedAt: number;
	    static createFrom(source: any = {}) {
	        return new PasswordHistoryMeta(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.changedAt = source["changedAt"];
	    }
	}
	export class AccountEditData {
	    id: string;
	    title: string;
	    login: string;
	    password: string;
	    url?: string;
	    notes?: string;
	    favorite?: boolean;
	    hasTOTP?: boolean;
	    passwordHistory?: PasswordHistoryMeta[];
	    updatedAt: number;
	    syncVersion?: string;
	    static createFrom(source: any = {}) {
	        return new AccountEditData(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.login = source["login"];
	        this.password = source["password"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.favorite = source["favorite"];
	        this.hasTOTP = source["hasTOTP"];
	        this.passwordHistory = this.convertValues(source["passwordHistory"], PasswordHistoryMeta);
	        this.updatedAt = source["updatedAt"];
	        this.syncVersion = source["syncVersion"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AccountInput {
	    title: string;
	    login: string;
	    password: string;
	    url: string;
	    notes: string;
	    favorite: boolean;
	    totpSecret: string;
	    keepExistingTOTP?: boolean;
	    static createFrom(source: any = {}) {
	        return new AccountInput(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.title = source["title"];
	        this.login = source["login"];
	        this.password = source["password"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.favorite = source["favorite"];
	        this.totpSecret = source["totpSecret"];
	        this.keepExistingTOTP = source["keepExistingTOTP"];
	    }
	}
	export class PasswordStrengthInfo {
	    score: number;
	    label: string;
	    tone: string;
	    weak: boolean;
	    static createFrom(source: any = {}) {
	        return new PasswordStrengthInfo(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.score = source["score"];
	        this.label = source["label"];
	        this.tone = source["tone"];
	        this.weak = source["weak"];
	    }
	}
	export class AccountSummary {
	    id: string;
	    title: string;
	    login: string;
	    url?: string;
	    notes?: string;
	    favorite?: boolean;
	    hasTOTP?: boolean;
	    passwordHistory?: PasswordHistoryMeta[];
	    updatedAt: number;
	    syncVersion?: string;
	    strength: PasswordStrengthInfo;
	    weak: boolean;
	    reusedCount: number;
	    reused: boolean;
	    static createFrom(source: any = {}) {
	        return new AccountSummary(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.login = source["login"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.favorite = source["favorite"];
	        this.hasTOTP = source["hasTOTP"];
	        this.passwordHistory = this.convertValues(source["passwordHistory"], PasswordHistoryMeta);
	        this.updatedAt = source["updatedAt"];
	        this.syncVersion = source["syncVersion"];
	        this.strength = this.convertValues(source["strength"], PasswordStrengthInfo);
	        this.weak = source["weak"];
	        this.reusedCount = source["reusedCount"];
	        this.reused = source["reused"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class AccountTOTPCode {
	    code: string;
	    remaining: number;
	    period: number;
	    static createFrom(source: any = {}) {
	        return new AccountTOTPCode(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.code = source["code"];
	        this.remaining = source["remaining"];
	        this.period = source["period"];
	    }
	}
	export class AuthRecoveryStatus {
	    available: boolean;
	    prfApiReady: boolean;
	    apiVersion: number;
	    uvpaAvailable: boolean;
	    configured: boolean;
	    backupConfigured: boolean;
	    label?: string;
	    method?: string;
	    authenticatorID?: string;
	    v3Blocked?: boolean;
	    static createFrom(source: any = {}) {
	        return new AuthRecoveryStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.prfApiReady = source["prfApiReady"];
	        this.apiVersion = source["apiVersion"];
	        this.uvpaAvailable = source["uvpaAvailable"];
	        this.configured = source["configured"];
	        this.backupConfigured = source["backupConfigured"];
	        this.label = source["label"];
	        this.method = source["method"];
	        this.authenticatorID = source["authenticatorID"];
	        this.v3Blocked = source["v3Blocked"];
	    }
	}
	export class CSVImportRowPreview {
	    index: number;
	    title: string;
	    category: string;
	    login: string;
	    url?: string;
	    hasTOTP?: boolean;
	    hasNotes?: boolean;
	    duplicate?: boolean;
	    conflict?: boolean;
	    static createFrom(source: any = {}) {
	        return new CSVImportRowPreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.title = source["title"];
	        this.category = source["category"];
	        this.login = source["login"];
	        this.url = source["url"];
	        this.hasTOTP = source["hasTOTP"];
	        this.hasNotes = source["hasNotes"];
	        this.duplicate = source["duplicate"];
	        this.conflict = source["conflict"];
	    }
	}
	export class CSVImportPreview {
	    token: string;
	    fileName: string;
	    detectedFormat: string;
	    totalRows: number;
	    skippedRows: number;
	    duplicateCount: number;
	    conflictCount: number;
	    records: CSVImportRowPreview[];
	    static createFrom(source: any = {}) {
	        return new CSVImportPreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.fileName = source["fileName"];
	        this.detectedFormat = source["detectedFormat"];
	        this.totalRows = source["totalRows"];
	        this.skippedRows = source["skippedRows"];
	        this.duplicateCount = source["duplicateCount"];
	        this.conflictCount = source["conflictCount"];
	        this.records = this.convertValues(source["records"], CSVImportRowPreview);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DeviceVersion {
	    id: string;
	    deleted: boolean;
	    title: string;
	    login: string;
	    static createFrom(source: any = {}) {
	        return new DeviceVersion(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.deleted = source["deleted"];
	        this.title = source["title"];
	        this.login = source["login"];
	    }
	}
	export class DeviceConflict {
	    recordID: string;
	    versions: DeviceVersion[];
	    static createFrom(source: any = {}) {
	        return new DeviceConflict(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.recordID = source["recordID"];
	        this.versions = this.convertValues(source["versions"], DeviceVersion);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DeviceExchangeResult {
	    status: string;
	    cursorBefore: number;
	    cursorAfter: number;
	    queueBefore: number;
	    queueAfter: number;
	    sent: number;
	    received: number;
	    summary: string;
	    errorReason?: string;
	    completedAt?: number;
	    static createFrom(source: any = {}) {
	        return new DeviceExchangeResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.cursorBefore = source["cursorBefore"];
	        this.cursorAfter = source["cursorAfter"];
	        this.queueBefore = source["queueBefore"];
	        this.queueAfter = source["queueAfter"];
	        this.sent = source["sent"];
	        this.received = source["received"];
	        this.summary = source["summary"];
	        this.errorReason = source["errorReason"];
	        this.completedAt = source["completedAt"];
	    }
	}
	export class DeviceMigrationPreview {
	    token: string;
	    count: number;
	    sourceSHA256: string;
	    static createFrom(source: any = {}) {
	        return new DeviceMigrationPreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.count = source["count"];
	        this.sourceSHA256 = source["sourceSHA256"];
	    }
	}
	export class DevicePeer {
	    id: string;
	    owner: boolean;
	    static createFrom(source: any = {}) {
	        return new DevicePeer(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.owner = source["owner"];
	    }
	}
	export class DeviceReconnectRecordDiff {
	    recordID: string;
	    side: string;
	    localVersions: number;
	    localDeletions: number;
	    mergedVersions: number;
	    mergedDeletions: number;
	    conflict: boolean;
	    editDeleteConflict: boolean;
	    variants: DeviceVersion[];
	    static createFrom(source: any = {}) {
	        return new DeviceReconnectRecordDiff(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.recordID = source["recordID"];
	        this.side = source["side"];
	        this.localVersions = source["localVersions"];
	        this.localDeletions = source["localDeletions"];
	        this.mergedVersions = source["mergedVersions"];
	        this.mergedDeletions = source["mergedDeletions"];
	        this.conflict = source["conflict"];
	        this.editDeleteConflict = source["editDeleteConflict"];
	        this.variants = this.convertValues(source["variants"], DeviceVersion);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DeviceReconnectPreview {
	    generation: number;
	    cursor: number;
	    checkpointSHA256: string;
	    comparison: string;
	    unsent: number;
	    pending: number;
	    diffs: DeviceReconnectRecordDiff[];
	    static createFrom(source: any = {}) {
	        return new DeviceReconnectPreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.generation = source["generation"];
	        this.cursor = source["cursor"];
	        this.checkpointSHA256 = source["checkpointSHA256"];
	        this.comparison = source["comparison"];
	        this.unsent = source["unsent"];
	        this.pending = source["pending"];
	        this.diffs = this.convertValues(source["diffs"], DeviceReconnectRecordDiff);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DeviceReconnectReview {
	    generation: number;
	    token: string;
	    stage: string;
	    cursor: number;
	    remaining: number;
	    records: number;
	    shortPath: boolean;
	    diffs: DeviceReconnectRecordDiff[];
	    static createFrom(source: any = {}) {
	        return new DeviceReconnectReview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.generation = source["generation"];
	        this.token = source["token"];
	        this.stage = source["stage"];
	        this.cursor = source["cursor"];
	        this.remaining = source["remaining"];
	        this.records = source["records"];
	        this.shortPath = source["shortPath"];
	        this.diffs = this.convertValues(source["diffs"], DeviceReconnectRecordDiff);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LANInvitationView {
	    id: string;
	    code: string;
	    origin: string;
	    deviceName: string;
	    qr: string;
	    qrText: string;
	    expiresAt: number;
	    expired: boolean;
	    approved?: string;
	    claimed: boolean;
	    candidates: lansync.PairingCandidate[];
	    static createFrom(source: any = {}) {
	        return new LANInvitationView(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.code = source["code"];
	        this.origin = source["origin"];
	        this.deviceName = source["deviceName"];
	        this.qr = source["qr"];
	        this.qrText = source["qrText"];
	        this.expiresAt = source["expiresAt"];
	        this.expired = source["expired"];
	        this.approved = source["approved"];
	        this.claimed = source["claimed"];
	        this.candidates = this.convertValues(source["candidates"], lansync.PairingCandidate);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LANTransportStatus {
	    isHost: boolean;
	    hostRunning: boolean;
	    hostOrigin?: string;
	    hostIP?: string;
	    deviceName?: string;
	    activeInvitation?: LANInvitationView;
	    joinHostOrigin?: string;
	    joinHostDeviceName?: string;
	    joinOwnerFingerprint?: string;
	    joinVerificationCode?: string;
	    joinRequestFingerprint?: string;
	    joinSubmitted?: boolean;
	    static createFrom(source: any = {}) {
	        return new LANTransportStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.isHost = source["isHost"];
	        this.hostRunning = source["hostRunning"];
	        this.hostOrigin = source["hostOrigin"];
	        this.hostIP = source["hostIP"];
	        this.deviceName = source["deviceName"];
	        this.activeInvitation = this.convertValues(source["activeInvitation"], LANInvitationView);
	        this.joinHostOrigin = source["joinHostOrigin"];
	        this.joinHostDeviceName = source["joinHostDeviceName"];
	        this.joinOwnerFingerprint = source["joinOwnerFingerprint"];
	        this.joinVerificationCode = source["joinVerificationCode"];
	        this.joinRequestFingerprint = source["joinRequestFingerprint"];
	        this.joinSubmitted = source["joinSubmitted"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ManagedPairingView {
	    code: string;
	    state: string;
	    expiresAt: number;
	    requestFingerprint?: string;
	    static createFrom(source: any = {}) {
	        return new ManagedPairingView(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.code = source["code"];
	        this.state = source["state"];
	        this.expiresAt = source["expiresAt"];
	        this.requestFingerprint = source["requestFingerprint"];
	    }
	}
	export class DevicesStatus {
	    role: string;
	    transportMode: string;
	    managedRelayAvailable: boolean;
	    managedRelayURL?: string;
	    relayIsLocal: boolean;
	    localRelayDir?: string;
	    lastSyncAt?: number;
	    exchangeStatusText?: string;
	    managedPairing?: ManagedPairingView;
	    lanStatus?: LANTransportStatus;
	    answerPrepared: boolean;
	    sessionID: string;
	    state: string;
	    fingerprint: string;
	    requestFingerprint: string;
	    deviceID: string;
	    peers: DevicePeer[];
	    queue: number;
	    pending: number;
	    cursor: number;
	    generation: number;
	    enabled: boolean;
	    paused: boolean;
	    conflicts: DeviceConflict[];
	    canRevoke: boolean;
	    relayURL: string;
	    lastRun?: DeviceExchangeResult;
	    static createFrom(source: any = {}) {
	        return new DevicesStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.transportMode = source["transportMode"];
	        this.managedRelayAvailable = source["managedRelayAvailable"];
	        this.managedRelayURL = source["managedRelayURL"];
	        this.relayIsLocal = source["relayIsLocal"];
	        this.localRelayDir = source["localRelayDir"];
	        this.lastSyncAt = source["lastSyncAt"];
	        this.exchangeStatusText = source["exchangeStatusText"];
	        this.managedPairing = this.convertValues(source["managedPairing"], ManagedPairingView);
	        this.lanStatus = this.convertValues(source["lanStatus"], LANTransportStatus);
	        this.answerPrepared = source["answerPrepared"];
	        this.sessionID = source["sessionID"];
	        this.state = source["state"];
	        this.fingerprint = source["fingerprint"];
	        this.requestFingerprint = source["requestFingerprint"];
	        this.deviceID = source["deviceID"];
	        this.peers = this.convertValues(source["peers"], DevicePeer);
	        this.queue = source["queue"];
	        this.pending = source["pending"];
	        this.cursor = source["cursor"];
	        this.generation = source["generation"];
	        this.enabled = source["enabled"];
	        this.paused = source["paused"];
	        this.conflicts = this.convertValues(source["conflicts"], DeviceConflict);
	        this.canRevoke = source["canRevoke"];
	        this.relayURL = source["relayURL"];
	        this.lastRun = this.convertValues(source["lastRun"], DeviceExchangeResult);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ExternalImportChoice {
	    index: number;
	    separate: boolean;
	    static createFrom(source: any = {}) {
	        return new ExternalImportChoice(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.separate = source["separate"];
	    }
	}
	export class ExternalImportRow {
	    index: number;
	    title: string;
	    login: string;
	    conflict: boolean;
	    static createFrom(source: any = {}) {
	        return new ExternalImportRow(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.title = source["title"];
	        this.login = source["login"];
	        this.conflict = source["conflict"];
	    }
	}
	export class ExternalImportReview {
	    token: string;
	    fileName: string;
	    accountCount: number;
	    totpEnabled: boolean;
	    records: ExternalImportRow[];
	    static createFrom(source: any = {}) {
	        return new ExternalImportReview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.fileName = source["fileName"];
	        this.accountCount = source["accountCount"];
	        this.totpEnabled = source["totpEnabled"];
	        this.records = this.convertValues(source["records"], ExternalImportRow);
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ExternalImportSelection {
	    token: string;
	    fileName: string;
	    static createFrom(source: any = {}) {
	        return new ExternalImportSelection(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.fileName = source["fileName"];
	    }
	}
	export class ExternalRestorePreview {
	    token: string;
	    fileName: string;
	    accountCount: number;
	    totpEnabled: boolean;
	    primaryPresent: boolean;
	    backupPresent: boolean;
	    static createFrom(source: any = {}) {
	        return new ExternalRestorePreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.fileName = source["fileName"];
	        this.accountCount = source["accountCount"];
	        this.totpEnabled = source["totpEnabled"];
	        this.primaryPresent = source["primaryPresent"];
	        this.backupPresent = source["backupPresent"];
	    }
	}
	export class HIBPAccountResult {
	    id: string;
	    breached: boolean;
	    static createFrom(source: any = {}) {
	        return new HIBPAccountResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.breached = source["breached"];
	    }
	}
	export class HIBPCheckResult {
	    results: HIBPAccountResult[];
	    failed: boolean;
	    static createFrom(source: any = {}) {
	        return new HIBPCheckResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.results = this.convertValues(source["results"], HIBPAccountResult);
	        this.failed = source["failed"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class LANDiagnosticResult {
	    ok: boolean;
	    category: string;
	    message: string;
	    details?: string;
	    canRetry: boolean;
	    fallbackModes: string[];
	    discoveredCount: number;
	    static createFrom(source: any = {}) {
	        return new LANDiagnosticResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ok = source["ok"];
	        this.category = source["category"];
	        this.message = source["message"];
	        this.details = source["details"];
	        this.canRetry = source["canRetry"];
	        this.fallbackModes = source["fallbackModes"];
	        this.discoveredCount = source["discoveredCount"];
	    }
	}
	export class LANHostView {
	    running: boolean;
	    origin: string;
	    hostIP: string;
	    deviceName: string;
	    static createFrom(source: any = {}) {
	        return new LANHostView(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.origin = source["origin"];
	        this.hostIP = source["hostIP"];
	        this.deviceName = source["deviceName"];
	    }
	}
	export class LANJoinPreview {
	    invitationID: string;
	    hostOrigin: string;
	    hostDeviceName: string;
	    ownerFingerprint: string;
	    expiresAt: number;
	    static createFrom(source: any = {}) {
	        return new LANJoinPreview(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.invitationID = source["invitationID"];
	        this.hostOrigin = source["hostOrigin"];
	        this.hostDeviceName = source["hostDeviceName"];
	        this.ownerFingerprint = source["ownerFingerprint"];
	        this.expiresAt = source["expiresAt"];
	    }
	}
	export class LANJoinRequestView {
	    requestFingerprint: string;
	    verificationCode: string;
	    hostOrigin: string;
	    hostDeviceName: string;
	    static createFrom(source: any = {}) {
	        return new LANJoinRequestView(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.requestFingerprint = source["requestFingerprint"];
	        this.verificationCode = source["verificationCode"];
	        this.hostOrigin = source["hostOrigin"];
	        this.hostDeviceName = source["hostDeviceName"];
	    }
	}
	export class LegacyStorageSelection {
	    token: string;
	    path: string;
	    targetPath: string;
	    static createFrom(source: any = {}) {
	        return new LegacyStorageSelection(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.token = source["token"];
	        this.path = source["path"];
	        this.targetPath = source["targetPath"];
	    }
	}
	export class MasterPasswordHintStatus {
	    configured: boolean;
	    mode: string;
	    text?: string;
	    updatedAt?: number;
	    static createFrom(source: any = {}) {
	        return new MasterPasswordHintStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.configured = source["configured"];
	        this.mode = source["mode"];
	        this.text = source["text"];
	        this.updatedAt = source["updatedAt"];
	    }
	}
	export class MasterPasswordHintTheme {
	    id: string;
	    label: string;
	    static createFrom(source: any = {}) {
	        return new MasterPasswordHintTheme(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.label = source["label"];
	    }
	}
	export class OSSecurityStatus {
	    supported: boolean;
	    screenCaptureProtected: boolean;
	    lockOnOSLock: boolean;
	    secureClipboardNative: boolean;
	    trayAvailable: boolean;
	    minimizeToTray: boolean;
	    lockOnMinimize: boolean;
	    static createFrom(source: any = {}) {
	        return new OSSecurityStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.supported = source["supported"];
	        this.screenCaptureProtected = source["screenCaptureProtected"];
	        this.lockOnOSLock = source["lockOnOSLock"];
	        this.secureClipboardNative = source["secureClipboardNative"];
	        this.trayAvailable = source["trayAvailable"];
	        this.minimizeToTray = source["minimizeToTray"];
	        this.lockOnMinimize = source["lockOnMinimize"];
	    }
	}
	export class PaperKeyKit {
	    key: string;
	    keyID: string;
	    qrCode: string;
	    createdAt: string;
	    vaultFormat: string;
	    static createFrom(source: any = {}) {
	        return new PaperKeyKit(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.key = source["key"];
	        this.keyID = source["keyID"];
	        this.qrCode = source["qrCode"];
	        this.createdAt = source["createdAt"];
	        this.vaultFormat = source["vaultFormat"];
	    }
	}
	export class PhoneTransferInvitation {
	    id: string;
	    qr: string;
	    invitation: string;
	    expires: number;
	    count: number;
	    static createFrom(source: any = {}) {
	        return new PhoneTransferInvitation(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.qr = source["qr"];
	        this.invitation = source["invitation"];
	        this.expires = source["expires"];
	        this.count = source["count"];
	    }
	}
	export class RecoveryReadiness {
	    v2Active: boolean;
	    v3Blocked: boolean;
	    v3RecoveryConfigured?: boolean;
	    recoveryKeyConfigured: boolean;
	    authRecoveryConfigured: boolean;
	    authRecoveryLabel?: string;
	    authRecoveryAvailable: boolean;
	    twoFAEnabled: boolean;
	    twoFABackupTotal: number;
	    twoFABackupRemaining: number;
	    masterHintConfigured: boolean;
	    backupPresent: boolean;
	    level: string;
	    score: number;
	    recommendations: string[];
	    static createFrom(source: any = {}) {
	        return new RecoveryReadiness(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.v2Active = source["v2Active"];
	        this.v3Blocked = source["v3Blocked"];
	        this.v3RecoveryConfigured = source["v3RecoveryConfigured"];
	        this.recoveryKeyConfigured = source["recoveryKeyConfigured"];
	        this.authRecoveryConfigured = source["authRecoveryConfigured"];
	        this.authRecoveryLabel = source["authRecoveryLabel"];
	        this.authRecoveryAvailable = source["authRecoveryAvailable"];
	        this.twoFAEnabled = source["twoFAEnabled"];
	        this.twoFABackupTotal = source["twoFABackupTotal"];
	        this.twoFABackupRemaining = source["twoFABackupRemaining"];
	        this.masterHintConfigured = source["masterHintConfigured"];
	        this.backupPresent = source["backupPresent"];
	        this.level = source["level"];
	        this.score = source["score"];
	        this.recommendations = source["recommendations"];
	    }
	}
	export class RecoveryShareCard {
	    index: number;
	    total: number;
	    share: string;
	    qrCode: string;
	    static createFrom(source: any = {}) {
	        return new RecoveryShareCard(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.index = source["index"];
	        this.total = source["total"];
	        this.share = source["share"];
	        this.qrCode = source["qrCode"];
	    }
	}
	export class RecoverySharesKit {
	    shares: RecoveryShareCard[];
	    kitID: string;
	    createdAt: string;
	    vaultFormat: string;
	    static createFrom(source: any = {}) {
	        return new RecoverySharesKit(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.shares = this.convertValues(source["shares"], RecoveryShareCard);
	        this.kitID = source["kitID"];
	        this.createdAt = source["createdAt"];
	        this.vaultFormat = source["vaultFormat"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class RelayProbeResult {
	    ok: boolean;
	    category: string;
	    message: string;
	    static createFrom(source: any = {}) {
	        return new RelayProbeResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ok = source["ok"];
	        this.category = source["category"];
	        this.message = source["message"];
	    }
	}
	export class RelaySwitchResult {
	    transportMode: string;
	    relayURL: string;
	    queue: number;
	    peerToken?: string;
	    static createFrom(source: any = {}) {
	        return new RelaySwitchResult(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.transportMode = source["transportMode"];
	        this.relayURL = source["relayURL"];
	        this.queue = source["queue"];
	        this.peerToken = source["peerToken"];
	    }
	}
	export class StorageLocationStatus {
	    state: string;
	    path: string;
	    legacyPaths: string[];
	    format: string;
	    algorithm: string;
	    backupPresent: boolean;
	    migrationPending: boolean;
	    temporaryFiles: number;
	    diagnostic: string;
	    static createFrom(source: any = {}) {
	        return new StorageLocationStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.path = source["path"];
	        this.legacyPaths = source["legacyPaths"];
	        this.format = source["format"];
	        this.algorithm = source["algorithm"];
	        this.backupPresent = source["backupPresent"];
	        this.migrationPending = source["migrationPending"];
	        this.temporaryFiles = source["temporaryFiles"];
	        this.diagnostic = source["diagnostic"];
	    }
	}
	export class TOTPSetup {
	    secret: string;
	    qrCode: string;
	    static createFrom(source: any = {}) {
	        return new TOTPSetup(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.secret = source["secret"];
	        this.qrCode = source["qrCode"];
	    }
	}
	export class TwoFABackupStatus {
	    enabled: boolean;
	    total: number;
	    remaining: number;
	    static createFrom(source: any = {}) {
	        return new TwoFABackupStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.total = source["total"];
	        this.remaining = source["remaining"];
	    }
	}
	export class VaultPublicStatus {
	    state: string;
	    v2ContainerPresent: boolean;
	    v2BackupPresent: boolean;
	    preparationFresh: boolean;
	    masterPasswordHint?: string;
	    authRecoveryConfigured?: boolean;
	    authRecoveryLabel?: string;
	    v3WorkspacePresent?: boolean;
	    static createFrom(source: any = {}) {
	        return new VaultPublicStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.v2ContainerPresent = source["v2ContainerPresent"];
	        this.v2BackupPresent = source["v2BackupPresent"];
	        this.preparationFresh = source["preparationFresh"];
	        this.masterPasswordHint = source["masterPasswordHint"];
	        this.authRecoveryConfigured = source["authRecoveryConfigured"];
	        this.authRecoveryLabel = source["authRecoveryLabel"];
	        this.v3WorkspacePresent = source["v3WorkspacePresent"];
	    }
	}
	export class WindowsHelloStatus {
	    available: boolean;
	    enabled: boolean;
	    message: string;
	    static createFrom(source: any = {}) {
	        return new WindowsHelloStatus(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.enabled = source["enabled"];
	        this.message = source["message"];
	    }
	}
	export class WindowsInstallInfo {
	    directory: string;
	    installed: boolean;
	    static createFrom(source: any = {}) {
	        return new WindowsInstallInfo(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.directory = source["directory"];
	        this.installed = source["installed"];
	    }
	}

}

export namespace qrtransfer {
	export class Candidate {
	    fingerprint: string;
	    deviceID: string;
	    static createFrom(source: any = {}) {
	        return new Candidate(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.fingerprint = source["fingerprint"];
	        this.deviceID = source["deviceID"];
	    }
	}
	export class Status {
	    closed: boolean;
	    candidates: Candidate[];
	    approved: string;
	    expires: number;
	    count: number;
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.closed = source["closed"];
	        this.candidates = this.convertValues(source["candidates"], Candidate);
	        this.approved = source["approved"];
	        this.expires = source["expires"];
	        this.count = source["count"];
	    }
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

