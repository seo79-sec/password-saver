export namespace main {

	export class Account {
	    id: string;
	    title: string;
	    login: string;
	    password: string;
	    updatedAt: number;

	    static createFrom(source: any = {}) {
	        return new Account(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.login = source["login"];
	        this.password = source["password"];
	        this.updatedAt = source["updatedAt"];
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
	export class VaultPublicStatus {
	    state: string;
	    v2ContainerPresent: boolean;
	    v2BackupPresent: boolean;
	    preparationFresh: boolean;

	    static createFrom(source: any = {}) {
	        return new VaultPublicStatus(source);
	    }

	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.v2ContainerPresent = source["v2ContainerPresent"];
	        this.v2BackupPresent = source["v2BackupPresent"];
	        this.preparationFresh = source["preparationFresh"];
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
