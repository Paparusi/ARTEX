"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";

interface Finding {
  id: number;
  title: string;
  severity: string;
  status: string;
  cwe?: string;
  cvss?: number;
  description: string;
  proof_request?: string;
  proof_response?: string;
}

interface Remediation {
  id: number;
  claimant_id: number;
  claim_time: string;
  fix_version?: string;
  outcome?: string;
  outcome_at?: string;
  attempt_count: number;
}

export default function FindingDetailPage() {
  const params = useParams();
  const findingId = params.id as string;

  const [finding, setFinding] = useState<Finding | null>(null);
  const [remediations, setRemediations] = useState<Remediation[]>([]);
  const [activeTab, setActiveTab] = useState<"details" | "remediation">("details");
  const [claimingFixed, setClaimingFixed] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchFinding();
    fetchRemediations();
  }, [findingId]);

  const fetchFinding = async () => {
    try {
      const res = await fetch(`/api/findings/${findingId}`);
      if (res.ok) {
        setFinding(await res.json());
      }
    } catch (err) {
      console.error(err);
    }
  };

  const fetchRemediations = async () => {
    try {
      const res = await fetch(`/api/findings/${findingId}/retest-status`);
      if (res.ok) {
        const data = await res.json();
        setRemediations(data.remediations || []);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleClaimFixed = async () => {
    setClaimingFixed(true);
    try {
      const res = await fetch(`/api/findings/${findingId}/claim-fixed`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fix_version: "", reason: "" }),
      });
      if (res.ok) {
        await fetchRemediations();
      }
    } finally {
      setClaimingFixed(false);
    }
  };

  if (loading) return <div className="p-6">Loading...</div>;
  if (!finding) return <div className="p-6">Finding not found</div>;

  return (
    <div className="p-6">
      <div className="mb-6">
        <div className="flex justify-between items-start mb-4">
          <div>
            <h1 className="text-2xl font-bold">{finding.title}</h1>
            <p className="text-gray-600">{finding.description}</p>
          </div>
          <span
            className={`px-4 py-2 rounded-full font-medium ${
              finding.severity === "critical"
                ? "bg-red-100 text-red-800"
                : finding.severity === "high"
                ? "bg-orange-100 text-orange-800"
                : "bg-yellow-100 text-yellow-800"
            }`}
          >
            {finding.severity.toUpperCase()}
          </span>
        </div>

        <div className="grid grid-cols-4 gap-4 mb-6">
          <div className="border rounded p-3">
            <div className="text-sm text-gray-600">Status</div>
            <div className="font-semibold">{finding.status}</div>
          </div>
          {finding.cvss && (
            <div className="border rounded p-3">
              <div className="text-sm text-gray-600">CVSS Score</div>
              <div className="font-semibold">{finding.cvss}</div>
            </div>
          )}
          {finding.cwe && (
            <div className="border rounded p-3">
              <div className="text-sm text-gray-600">CWE</div>
              <div className="font-semibold">{finding.cwe}</div>
            </div>
          )}
          <div className="border rounded p-3">
            <div className="text-sm text-gray-600">Remediation Attempts</div>
            <div className="font-semibold">{remediations.length}</div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="border-b mb-6">
        <div className="flex gap-4">
          <button
            onClick={() => setActiveTab("details")}
            className={`px-4 py-2 font-medium ${
              activeTab === "details"
                ? "border-b-2 border-blue-600 text-blue-600"
                : "text-gray-600 hover:text-gray-900"
            }`}
          >
            Details & Evidence
          </button>
          <button
            onClick={() => setActiveTab("remediation")}
            className={`px-4 py-2 font-medium ${
              activeTab === "remediation"
                ? "border-b-2 border-blue-600 text-blue-600"
                : "text-gray-600 hover:text-gray-900"
            }`}
          >
            Remediation ({remediations.length})
          </button>
        </div>
      </div>

      {/* Details Tab */}
      {activeTab === "details" && (
        <div className="space-y-6">
          <div>
            <h3 className="font-semibold mb-2">Proof of Concept</h3>
            {finding.proof_request && (
              <div className="bg-gray-50 p-4 rounded mb-2">
                <div className="text-sm text-gray-600 mb-1">Request</div>
                <pre className="text-sm overflow-x-auto">{finding.proof_request}</pre>
              </div>
            )}
            {finding.proof_response && (
              <div className="bg-gray-50 p-4 rounded">
                <div className="text-sm text-gray-600 mb-1">Response</div>
                <pre className="text-sm overflow-x-auto">{finding.proof_response}</pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Remediation Tab */}
      {activeTab === "remediation" && (
        <div className="space-y-6">
          {remediations.length === 0 ? (
            <div className="text-center text-gray-500 py-8">
              <p>No remediation attempts yet.</p>
              <button
                onClick={handleClaimFixed}
                disabled={claimingFixed}
                className="mt-4 px-4 py-2 bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50"
              >
                {claimingFixed ? "Claiming..." : "Claim Finding Fixed"}
              </button>
            </div>
          ) : (
            <>
              {remediations.map((r, idx) => (
                <div key={r.id} className="border rounded p-4">
                  <div className="flex justify-between items-start mb-2">
                    <div>
                      <div className="font-semibold">Attempt #{remediations.length - idx}</div>
                      <div className="text-sm text-gray-600">
                        Claimed: {new Date(r.claim_time).toLocaleString()}
                      </div>
                    </div>
                    {r.outcome && (
                      <span
                        className={`px-3 py-1 rounded text-sm font-medium ${
                          r.outcome === "verified-fixed"
                            ? "bg-green-100 text-green-800"
                            : r.outcome === "still-vulnerable"
                            ? "bg-red-100 text-red-800"
                            : "bg-gray-100 text-gray-800"
                        }`}
                      >
                        {r.outcome === "verified-fixed"
                          ? "✓ Fixed"
                          : r.outcome === "still-vulnerable"
                          ? "✗ Still Vulnerable"
                          : "? Needs Review"}
                      </span>
                    )}
                  </div>
                  {r.fix_version && (
                    <div className="text-sm text-gray-600 mb-2">Version: {r.fix_version}</div>
                  )}
                  {r.outcome_at && (
                    <div className="text-sm text-gray-600">
                      Retested: {new Date(r.outcome_at).toLocaleString()}
                    </div>
                  )}
                </div>
              ))}

              {remediations[0]?.outcome !== "verified-fixed" && (
                <button
                  onClick={handleClaimFixed}
                  disabled={claimingFixed}
                  className="w-full px-4 py-2 bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50"
                >
                  {claimingFixed ? "Claiming..." : "Claim Finding Fixed Again"}
                </button>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
