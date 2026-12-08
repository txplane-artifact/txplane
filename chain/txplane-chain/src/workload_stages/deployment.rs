//! Opt-in branch evidence, independent of the stage guard call counts.
use super::RECORDING;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Serialize)]
pub(super) struct DeploymentPath {
    schema: &'static str,
    kind: Option<&'static str>,
    artifact_sha256: String,
    member_count: Option<usize>,
    pub(super) complete: bool,
    pub(super) error: Option<&'static str>,
    published: bool,
}

impl DeploymentPath {
    pub(super) fn finish(&mut self, error: Option<&'static str>) {
        self.complete =
            error.is_none() && self.published && self.member_count.is_some_and(|n| n > 0);
        self.error = if self.complete {
            None
        } else {
            Some(error.unwrap_or("deployment did not complete publication"))
        };
    }
}

pub(crate) fn enable_deployment_proof() {
    RECORDING.with_borrow_mut(|slot| {
        let recording = slot
            .as_mut()
            .expect("deployment proof requires stage collector");
        assert!(recording.active.is_none() && recording.transactions.is_empty());
        recording.deployment_proof = true;
    });
}

pub(crate) fn deployment_input(code: &[u8], package: bool) {
    RECORDING.with_borrow_mut(|slot| {
        let Some(recording) = slot.as_mut().filter(|r| r.deployment_proof) else {
            return;
        };
        let Some(active) = recording.active.as_mut() else {
            return;
        };
        if active.path_observation.is_some() {
            active.error = Some("duplicate deployment path input");
            return;
        }
        // This extra identity hash belongs to the opt-in probe overhead. The
        // ordinary off/count/trace paths do not calculate it.
        active.path_observation = Some(DeploymentPath {
            schema: "txplane.e06-deployment-path.v1",
            kind: Some(if package { "bpa" } else { "single" }),
            artifact_sha256: format!("{:x}", Sha256::digest(code)),
            member_count: if package { None } else { Some(1) },
            complete: false,
            error: Some("deployment did not complete publication"),
            published: false,
        });
    });
}

pub(crate) fn deployment_members(count: usize) {
    RECORDING.with_borrow_mut(|slot| {
        let Some(recording) = slot.as_mut().filter(|r| r.deployment_proof) else {
            return;
        };
        let Some(active) = recording.active.as_mut() else {
            return;
        };
        if let Some(path) = active.path_observation.as_mut()
            && path.kind == Some("bpa")
            && path.member_count.is_none()
            && count > 0
        {
            path.member_count = Some(count);
        } else {
            active.error = Some("invalid deployment member inventory");
        }
    });
}

pub(crate) fn deployment_published() {
    RECORDING.with_borrow_mut(|slot| {
        let Some(recording) = slot.as_mut().filter(|r| r.deployment_proof) else {
            return;
        };
        let Some(active) = recording.active.as_mut() else {
            return;
        };
        if let Some(path) = active.path_observation.as_mut()
            && !path.published
        {
            path.published = true;
        } else {
            active.error = Some("duplicate or unbound deployment publication");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload_stages::{Session, begin, finish};
    use std::time::Instant;

    #[test]
    fn incomplete_and_completed_deployments_have_distinct_evidence() {
        let session = Session::start_count();
        enable_deployment_proof();
        begin(Instant::now());
        deployment_input(b"unparsed package", true);
        finish(1, 0, 1);
        begin(Instant::now());
        deployment_input(b"parsed package", true);
        deployment_members(3);
        deployment_published();
        finish(2, 1, 2);
        let records = session.finish();
        let incomplete = records[0].path_observation.as_ref().unwrap();
        assert_eq!(incomplete.member_count, None);
        assert!(!incomplete.complete && incomplete.error.is_some());
        let complete = records[1].path_observation.as_ref().unwrap();
        assert_eq!(complete.member_count, Some(3));
        assert!(complete.complete && complete.published && complete.error.is_none());
        // No stage guards ran: this branch evidence alone cannot prove visits.
        assert!(records[1].counts.is_empty());
    }

    #[test]
    fn repeated_publication_or_unrequested_probe_cannot_claim_completion() {
        let session = Session::start_count();
        begin(Instant::now());
        deployment_input(b"disabled", false);
        deployment_published();
        finish(1, 0, 1);
        assert!(session.finish()[0].path_observation.is_none());

        let session = Session::start_count();
        enable_deployment_proof();
        begin(Instant::now());
        deployment_input(b"single", false);
        deployment_published();
        deployment_published();
        finish(1, 0, 1);
        let records = session.finish();
        assert!(!records[0].path_observation.as_ref().unwrap().complete);
        assert!(records[0].error.is_some());
    }
}
