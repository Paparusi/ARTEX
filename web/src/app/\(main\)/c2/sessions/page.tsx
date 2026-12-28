"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

interface C2Session {
  id: string;
  payload_id?: string;
  c2_profile_id: string;
  target_host: string;
  target_user?: string;
  status: string;
  connected_at: string;
  last_seen: string;
}

export default function C2SessionsPage() {
  const [sessions, setSessions] = useState<C2Session[]>([]);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);

  useEffect(() => {
    fetchSessions();
    if (autoRefresh) {
      const interval = setInterval(fetchSessions, 5000);
      return () => clearInterval(interval);
    }
  }, [autoRefresh]);

  const fetchSessions = async () => {
    try {
      const res = await fetch("/api/c2-sessions");
      if (res.ok) {
        setSessions(await res.json());
      }
    } finally {
      setLoading(false);
    }
  };

  const handleKillSession = async (sessionID: string) => {
    if (confirm(`Kill session ${sessionID}?`)) {
      await fetch(`/api/c2-sessions/${sessionID}`, { method: "DELETE" });
      fetchSessions();
    }
  };

  if (loading) return <div className="p-6">Loading sessions...</div>;

  return (
    <div className="p-6">
      <div className="flex justify-between items-center mb-6">
        <h1 className="text-2xl font-bold">Active C2 Sessions ({sessions.length})</h1>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={autoRefresh}
            onChange={(e) => setAutoRefresh(e.target.checked)}
          />
          <span>Auto-refresh</span>
        </label>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b">
            <tr>
              <th className="text-left p-2">Session ID</th>
              <th className="text-left p-2">Target</th>
              <th className="text-left p-2">User</th>
              <th className="text-left p-2">Status</th>
              <th className="text-left p-2">Connected</th>
              <th className="text-left p-2">Last Seen</th>
              <th className="text-left p-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {sessions.length === 0 ? (
              <tr>
                <td colSpan={7} className="text-center p-4 text-gray-500">
                  No active C2 sessions
                </td>
              </tr>
            ) : (
              sessions.map((session) => (
                <tr key={session.id} className="border-b hover:bg-gray-50">
                  <td className="p-2 font-mono text-xs">{session.id.substring(0, 8)}</td>
                  <td className="p-2">{session.target_host}</td>
                  <td className="p-2">{session.target_user || "-"}</td>
                  <td className="p-2">
                    <span
                      className={`px-2 py-1 rounded text-xs font-medium ${
                        session.status === "active"
                          ? "bg-green-100 text-green-800"
                          : "bg-gray-100 text-gray-800"
                      }`}
                    >
                      {session.status}
                    </span>
                  </td>
                  <td className="p-2 text-xs">
                    {new Date(session.connected_at).toLocaleString()}
                  </td>
                  <td className="p-2 text-xs">
                    {new Date(session.last_seen).toLocaleString()}
                  </td>
                  <td className="p-2">
                    <div className="flex gap-2">
                      <Link
                        href={`/c2/sessions/${session.id}`}
                        className="px-2 py-1 text-xs border rounded hover:bg-blue-50"
                      >
                        Console
                      </Link>
                      <button
                        onClick={() => handleKillSession(session.id)}
                        className="px-2 py-1 text-xs border rounded hover:bg-red-50 text-red-600"
                      >
                        Kill
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
