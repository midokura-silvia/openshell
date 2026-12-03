// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Validation of the built-in Linux backend's audit evidence.

use openshell_isolation_interface::contract::BackendError;

/// Validate the built-in Linux backend's measured enforcement state for the
/// bound policy's Landlock compatibility mode.
pub fn validate_native_linux_audit(
    evidence: &serde_json::Value,
    landlock: crate::boundary_protocol::LandlockCompatibilityWire,
) -> Result<(), BackendError> {
    let audit: crate::boundary_protocol::NativeLinuxSandboxAuditEvidence =
        serde_json::from_value(evidence.clone()).map_err(|error| {
            BackendError::Confirm(format!("decode Linux sandbox audit evidence: {error}"))
        })?;
    audit.validate(landlock)
}

#[cfg(test)]
mod tests {
    use super::validate_native_linux_audit;
    use crate::boundary_protocol::LandlockCompatibilityWire;

    fn complete_evidence() -> serde_json::Value {
        serde_json::json!({
                "capabilities": {"inheritable": 0, "permitted": 0, "effective": 0,
                    "bounding": 0, "ambient": 0},
                "no_new_privileges": true, "sandbox_dumpable": false,
                "child_dumpable": true, "core_limit_zero": true,
                "native_architecture": "test", "kernel_release": "test",
                "seccomp": {
                    "new_listener": true, "notification_round_trip": true,
                    "id_validation": true, "addfd_send": true,
                    "retained_socket_operation": true, "proc_fd_identity": true,
                    "task_memory_read": true, "task_memory_write": true, "cancellation": true,
                    "task_memory_writes_disabled": false
                },
                "landlock_abi": 3, "landlock_allow_deny": true,
                "udp_dns_round_trip": true, "tcp_dns_round_trip": true,
                "tcp_allow_round_trip": true, "tcp_deny_round_trip": true,
                "socket_loopback_confinement": true
        })
    }

    #[test]
    fn default_validator_accepts_complete_linux_evidence() {
        let evidence = complete_evidence();
        for mode in [
            LandlockCompatibilityWire::HardRequirement,
            LandlockCompatibilityWire::BestEffort,
        ] {
            validate_native_linux_audit(&evidence, mode).unwrap();
        }
        let mut incomplete = evidence;
        incomplete["no_new_privileges"] = false.into();
        assert!(
            validate_native_linux_audit(&incomplete, LandlockCompatibilityWire::HardRequirement)
                .is_err()
        );
    }

    #[test]
    fn default_validator_checks_landlock_against_the_compatibility_mode() {
        // Absent Landlock (ABI 0, probe not run) is admissible under
        // best_effort only.
        let mut absent = complete_evidence();
        absent["landlock_abi"] = 0.into();
        absent["landlock_allow_deny"] = false.into();
        validate_native_linux_audit(&absent, LandlockCompatibilityWire::BestEffort).unwrap();
        assert!(
            validate_native_linux_audit(&absent, LandlockCompatibilityWire::HardRequirement)
                .is_err()
        );

        // A measured older ABI (e.g. v1 under gVisor) is measured, not
        // proven: best_effort accepts it, hard_requirement does not.
        let mut older = complete_evidence();
        older["landlock_abi"] = 1.into();
        older["landlock_allow_deny"] = false.into();
        validate_native_linux_audit(&older, LandlockCompatibilityWire::BestEffort).unwrap();
        assert!(
            validate_native_linux_audit(&older, LandlockCompatibilityWire::HardRequirement)
                .is_err()
        );

        // An ABI at or above the floor without a passing probe is rejected in
        // either mode.
        let mut unproven = complete_evidence();
        unproven["landlock_abi"] = 4.into();
        unproven["landlock_allow_deny"] = false.into();
        assert!(
            validate_native_linux_audit(&unproven, LandlockCompatibilityWire::HardRequirement)
                .is_err()
        );
        assert!(
            validate_native_linux_audit(&unproven, LandlockCompatibilityWire::BestEffort).is_err()
        );
    }

    #[test]
    fn default_validator_rejects_unknown_platform_and_incomplete_evidence() {
        for platform in ["windows_mxc", "unknown", "linux"] {
            let evidence = serde_json::json!({"platform": platform, "evidence": {}});
            assert!(
                validate_native_linux_audit(&evidence, LandlockCompatibilityWire::HardRequirement)
                    .is_err()
            );
        }
    }
}
