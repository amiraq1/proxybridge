package com.amiraq1.proxybridge

import com.amiraq1.proxybridge.bridge.BridgeGateway
import com.amiraq1.proxybridge.data.BridgeResult
import com.amiraq1.proxybridge.data.ProxyBridgeRepository
import com.amiraq1.proxybridge.model.SCHEMA_VERSION
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyBridgeRepositoryTest {

    private class FakeBridgeGateway : BridgeGateway {
        var unlocked = false

        override fun unlock(passphrase: String) {
            unlocked = passphrase.isNotBlank()
        }

        override fun lock() {
            unlocked = false
        }

        override fun close() = Unit

        override fun statusJSON(): String = """
            {
              "schema_version": "$SCHEMA_VERSION",
              "ok": true,
              "command": "proxybridge status",
              "request_id": "req_1",
              "timestamp": "2026-12-08T10:00:00Z",
              "data": {
                "db_path": "/data/user/0/com.amiraq1.proxybridge/files/proxybridge.db",
                "vault_path": "/data/user/0/com.amiraq1.proxybridge/files/vault.enc",
                "vault_initialized": true,
                "vault_unlocked": $unlocked,
                "active_profile": "default",
                "provider_count": 1,
                "proxy_count": 2,
                "pending_approvals": 1,
                "pending_journal": 0
              }
            }
        """.trimIndent()

        override fun listProvidersJSON(): String = """
            {
              "schema_version": "$SCHEMA_VERSION",
              "ok": true,
              "data": [
                {
                  "id": "prv_1",
                  "kind": "urnetwork",
                  "display_name": "Primary",
                  "status": "active"
                }
              ]
            }
        """.trimIndent()

        override fun addURnetworkProviderJSON(displayName: String, token: String, approvalId: String): String =
            if (approvalId.isBlank()) {
                """
                {
                  "schema_version": "$SCHEMA_VERSION",
                  "ok": false,
                  "approval": {
                    "status": "pending_approval",
                    "approval_id": "apr_123",
                    "action": "provider.add",
                    "scope": "write",
                    "params_hash": "abc123def456",
                    "expires_at": "2026-12-08T10:15:00Z"
                  },
                  "error": {
                    "code": "APPROVAL_REQUIRED",
                    "message": "out-of-band approval required"
                  }
                }
                """.trimIndent()
            } else {
                """
                {
                  "schema_version": "$SCHEMA_VERSION",
                  "ok": true,
                  "data": {
                    "id": "prv_2",
                    "kind": "urnetwork",
                    "display_name": "$displayName",
                    "status": "active"
                  }
                }
                """.trimIndent()
            }

        override fun addLocalProviderJSON(kind: String, displayName: String, approvalId: String): String = ""
        override fun importStandardProxyJSON(providerId: String, label: String, proxyUrl: String, approvalId: String): String = ""
        override fun importWireGuardProfileJSON(providerId: String, label: String, confText: String, approvalId: String): String = ""
        override fun listProxiesJSON(providerId: String): String = """{"schema_version":"$SCHEMA_VERSION","ok":true,"data":[]}"""
        override fun createHTTPSProxyJSON(providerId: String, label: String, locationCode: String, approvalId: String, uniqueExit: Boolean): String = ""
        override fun testProxyJSON(proxyId: String, checkUrl: String): String = ""
        override fun deleteProxyJSON(proxyId: String, approvalId: String): String = ""

        override fun runDiagnosticsJSON(
            proxyId: String,
            targetUrl: String,
            ipEndpoint: String,
            dnsHost: String,
            samples: Long,
            compareDirect: Boolean
        ): String = """
            {
              "schema_version": "$SCHEMA_VERSION",
              "ok": true,
              "data": {
                "run_id": "diag_1",
                "mode": "proxy",
                "proxy_id": "$proxyId",
                "status": "healthy",
                "samples_requested": 3,
                "samples_succeeded": 3,
                "success_rate": 1.0,
                "min_ms": 18,
                "avg_ms": 22,
                "max_ms": 28,
                "jitter_ms": 10,
                "exit_ip": "203.0.113.55"
              }
            }
        """.trimIndent()
        override fun diagnosticsHistoryJSON(proxyId: String, limit: Long): String = """{"schema_version":"$SCHEMA_VERSION","ok":true,"data":[]}"""
        override fun listApprovalsJSON(statusFilter: String): String = """{"schema_version":"$SCHEMA_VERSION","ok":true,"data":[]}"""

                override fun approveRequestJSON(approvalId: String, note: String): String = """
            {
              "schema_version": "$SCHEMA_VERSION",
              "ok": true,
              "data": {
                "approval_id": "$approvalId",
                "action": "provider.add",
                "scope": "write",
                "target_ref": "urnetwork",
                "params_hash": "abc123def456",
                "requested_by": "android:local",
                "status": "approved",
                "created_at": "2026-12-08T10:00:00Z",
                "expires_at": "2026-12-08T10:15:00Z",
                "decision_note": "$note"
              }
            }
        """.trimIndent()

        override fun denyRequestJSON(approvalId: String, note: String): String = ""

        // Moved outside the verifyAuditJSON string as real overrides.
        override fun setSocketProtector(protector: bridge.SocketProtector) {}

        override fun startProxySessionJSON(proxyId: String, optionsJSON: String) = "{}"
        override fun stopProxySessionJSON(sessionId: String) = "{}"
        override fun proxySessionStatusJSON(sessionId: String) = "{}"

        override fun verifyAuditJSON(): String = """
            {
              "schema_version": "$SCHEMA_VERSION",
              "ok": true,
              "data": {
                "valid": true,
                "checked_count": 5,
                "last_seq": 5,
                "last_entry_hash": "deadbeef"
              }
            }
        """.trimIndent()
    }

    @Test
    fun parsesStatusApprovalAndDiagnosticsEnvelopes() {
        val gateway = FakeBridgeGateway()
        val repo = ProxyBridgeRepository(gateway)

        val status = repo.getStatus()
        assertTrue(status is BridgeResult.Success)
        assertFalse((status as BridgeResult.Success).data.vaultUnlocked)
        assertEquals(1, status.data.pendingApprovals)

        val challenge = repo.addURnetworkProvider("Main", "secret-token")
        assertTrue(challenge is BridgeResult.ApprovalRequired)
        val pending = (challenge as BridgeResult.ApprovalRequired).approval
        assertEquals("apr_123", pending.approvalId)
        assertEquals("abc123def456", pending.paramsHash)

        val approved = repo.approveRequest(pending.approvalId, "biometric-ok")
        assertTrue(approved is BridgeResult.Success)
        assertEquals("approved", (approved as BridgeResult.Success).data.status)

        val created = repo.addURnetworkProvider("Main", "secret-token", pending.approvalId)
        assertTrue(created is BridgeResult.Success)
        assertEquals("urnetwork", (created as BridgeResult.Success).data.kind)

        val diag = repo.runDiagnostics(proxyId = "px_1")
        assertTrue(diag is BridgeResult.Success)
        assertEquals("healthy", (diag as BridgeResult.Success).data.status)
        assertEquals("203.0.113.55", diag.data.exitIp)

        val audit = repo.verifyAudit()
        assertTrue(audit is BridgeResult.Success)
        assertTrue((audit as BridgeResult.Success).data.valid)
    }
}
