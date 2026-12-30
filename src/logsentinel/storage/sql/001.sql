CREATE TABLE migrations (
    version INTEGER PRIMARY KEY CHECK(version > 0),
    checksum TEXT NOT NULL CHECK(length(checksum)=64),
    applied TEXT NOT NULL
);
CREATE TABLE cases (
    case_id TEXT PRIMARY KEY NOT NULL CHECK(length(case_id)=32),
    title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 160),
    description TEXT NOT NULL CHECK(length(description)<=2048),
    analyst TEXT CHECK(length(analyst) BETWEEN 1 AND 64),
    status TEXT NOT NULL CHECK(status IN ('OPEN','IN_PROGRESS','RESOLVED','CLOSED')),
    priority TEXT NOT NULL CHECK(priority IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    created TEXT NOT NULL,
    modified TEXT NOT NULL,
    closed TEXT,
    closed_by TEXT,
    CHECK((status='CLOSED')=(closed IS NOT NULL)),
    CHECK((closed IS NULL)=(closed_by IS NULL))
);
CREATE TABLE sources (
    case_id TEXT NOT NULL REFERENCES cases,
    digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^a-f0-9]*'),
    locator TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    format TEXT NOT NULL,
    imported TEXT NOT NULL,
    verified INTEGER NOT NULL CHECK(verified=1),
    accepted INTEGER NOT NULL CHECK(accepted BETWEEN 1 AND 150000),
    rejected INTEGER NOT NULL CHECK(rejected=0),
    PRIMARY KEY(case_id,digest)
) WITHOUT ROWID;
CREATE TABLE events (
    case_id TEXT NOT NULL, digest TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    occurred TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','unknown')),
    host TEXT, user TEXT, source_ip TEXT,
    PRIMARY KEY(case_id,digest,ordinal),
    FOREIGN KEY(case_id,digest) REFERENCES sources DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE TABLE runs (
    case_id TEXT NOT NULL REFERENCES cases,
    run_id TEXT NOT NULL CHECK(length(run_id)=32),
    kind TEXT NOT NULL CHECK(kind IN ('rules','ml')),
    engine TEXT NOT NULL,
    config_id TEXT NOT NULL CHECK(length(config_id)=64),
    started TEXT NOT NULL, finished TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('COMPLETE','FAILED')),
    events INTEGER NOT NULL CHECK(events>=0),
    findings INTEGER NOT NULL CHECK(findings>=0),
    incidents INTEGER NOT NULL CHECK(incidents>=0),
    assessments INTEGER NOT NULL CHECK(assessments>=0),
    anomalies INTEGER NOT NULL CHECK(anomalies>=0),
    PRIMARY KEY(case_id,run_id)
) WITHOUT ROWID;
CREATE TABLE run_sources (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,digest),
    FOREIGN KEY(case_id,run_id) REFERENCES runs,
    FOREIGN KEY(case_id,digest) REFERENCES sources
) WITHOUT ROWID;
CREATE TABLE findings (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, finding_id TEXT NOT NULL,
    digest TEXT NOT NULL, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
    observed TEXT NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,finding_id),
    UNIQUE(case_id,run_id,finding_id,digest),
    FOREIGN KEY(case_id,run_id,digest) REFERENCES run_sources
) WITHOUT ROWID;
CREATE TABLE finding_refs (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, finding_id TEXT NOT NULL,
    digest TEXT NOT NULL, ordinal INTEGER NOT NULL, position INTEGER NOT NULL CHECK(position>=0),
    PRIMARY KEY(case_id,run_id,finding_id,ordinal),
    UNIQUE(case_id,run_id,finding_id,position),
    FOREIGN KEY(case_id,run_id,finding_id,digest)
        REFERENCES findings(case_id,run_id,finding_id,digest),
    FOREIGN KEY(case_id,digest,ordinal) REFERENCES events
) WITHOUT ROWID;
CREATE TABLE incidents (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, incident_id TEXT NOT NULL,
    observed TEXT NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,incident_id),
    FOREIGN KEY(case_id,run_id) REFERENCES runs
) WITHOUT ROWID;
CREATE TABLE members (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, incident_id TEXT NOT NULL,
    finding_id TEXT NOT NULL, position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 2),
    PRIMARY KEY(case_id,run_id,incident_id,position),
    UNIQUE(case_id,run_id,finding_id),
    FOREIGN KEY(case_id,run_id,incident_id) REFERENCES incidents,
    FOREIGN KEY(case_id,run_id,finding_id) REFERENCES findings
) WITHOUT ROWID;
CREATE TABLE assessments (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, assessment_id TEXT NOT NULL,
    finding_id TEXT, incident_id TEXT,
    score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
    level TEXT NOT NULL CHECK(level IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    policy_id TEXT NOT NULL CHECK(length(policy_id)=64), payload TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,assessment_id),
    CHECK((finding_id IS NULL)<>(incident_id IS NULL)),
    UNIQUE(case_id,run_id,finding_id), UNIQUE(case_id,run_id,incident_id),
    FOREIGN KEY(case_id,run_id,finding_id) REFERENCES findings,
    FOREIGN KEY(case_id,run_id,incident_id) REFERENCES incidents
) WITHOUT ROWID;
CREATE TABLE assessment_refs (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, assessment_id TEXT NOT NULL,
    digest TEXT NOT NULL, ordinal INTEGER NOT NULL,
    PRIMARY KEY(case_id,run_id,assessment_id,digest,ordinal),
    FOREIGN KEY(case_id,run_id,assessment_id) REFERENCES assessments,
    FOREIGN KEY(case_id,run_id,digest) REFERENCES run_sources,
    FOREIGN KEY(case_id,digest,ordinal) REFERENCES events
) WITHOUT ROWID;
CREATE TABLE models (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL,
    model_id TEXT NOT NULL CHECK(length(model_id)=64),
    algorithm TEXT NOT NULL, experimental INTEGER NOT NULL CHECK(experimental=1),
    payload TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id),
    FOREIGN KEY(case_id,run_id) REFERENCES runs
) WITHOUT ROWID;
CREATE TABLE anomalies (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, anomaly_id TEXT NOT NULL,
    digest TEXT NOT NULL, ordinal INTEGER NOT NULL, observed TEXT NOT NULL,
    score REAL NOT NULL, threshold REAL NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,anomaly_id),
    CHECK(score>threshold),
    FOREIGN KEY(case_id,run_id) REFERENCES models,
    FOREIGN KEY(case_id,run_id,digest) REFERENCES run_sources,
    FOREIGN KEY(case_id,digest,ordinal) REFERENCES events
) WITHOUT ROWID;
CREATE TABLE corroborations (
    case_id TEXT NOT NULL, run_id TEXT NOT NULL, anomaly_id TEXT NOT NULL, finding_id TEXT NOT NULL,
    PRIMARY KEY(case_id,run_id,anomaly_id,finding_id),
    UNIQUE(case_id,run_id,finding_id),
    FOREIGN KEY(case_id,run_id,anomaly_id) REFERENCES anomalies,
    FOREIGN KEY(case_id,run_id,finding_id) REFERENCES findings
) WITHOUT ROWID;
CREATE TABLE audit (
    entry INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases, run_id TEXT,
    at TEXT NOT NULL, actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 64),
    action TEXT NOT NULL, outcome TEXT NOT NULL CHECK(outcome IN ('OK','FAILED','DUPLICATE')),
    digest TEXT,
    FOREIGN KEY(case_id,run_id) REFERENCES runs,
    FOREIGN KEY(case_id,digest) REFERENCES sources
);
