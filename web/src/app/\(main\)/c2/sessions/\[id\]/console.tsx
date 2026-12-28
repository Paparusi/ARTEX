"use client";

import { useParams } from "next/navigation";
import { useEffect, useState, useRef } from "react";

interface CommandResult {
  id: string;
  command: string;
  output: string;
  executed_at: string;
  status: "success" | "error";
}

export default function C2ConsolePage() {
  const params = useParams();
  const sessionID = params.id as string;

  const [commands, setCommands] = useState<CommandResult[]>([]);
  const [input, setInput] = useState("");
  const [executing, setExecuting] = useState(false);
  const outputRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    fetchHistory();
    const interval = setInterval(fetchHistory, 2000);
    return () => clearInterval(interval);
  }, [sessionID]);

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [commands]);

  const fetchHistory = async () => {
    try {
      const res = await fetch(`/api/c2-sessions/${sessionID}/history`);
      if (res.ok) {
        setCommands(await res.json());
      }
    } catch (err) {
      console.error("Failed to fetch history:", err);
    }
  };

  const executeCommand = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim()) return;

    setExecuting(true);
    try {
      const res = await fetch(`/api/c2-sessions/${sessionID}/execute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ command: input }),
      });

      if (res.ok) {
        setInput("");
        fetchHistory();
      }
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div className="p-6 h-screen flex flex-col">
      <div className="mb-4">
        <h1 className="text-2xl font-bold">C2 Console: {sessionID}</h1>
        <p className="text-sm text-gray-600">Interactive command execution</p>
      </div>

      <div
        ref={outputRef}
        className="flex-1 border rounded p-4 bg-black text-green-400 font-mono text-sm overflow-y-auto mb-4"
      >
        {commands.length === 0 ? (
          <div className="text-gray-600">No commands executed yet...</div>
        ) : (
          commands.map((cmd, idx) => (
            <div key={idx} className="mb-4">
              <div className="text-blue-400">$ {cmd.command}</div>
              <div className={cmd.status === "error" ? "text-red-400" : "text-green-400"}>
                {cmd.output}
              </div>
            </div>
          ))
        )}
      </div>

      <form onSubmit={executeCommand} className="flex gap-2">
        <span className="text-green-400 font-mono">$</span>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          disabled={executing}
          placeholder="Enter command..."
          className="flex-1 border rounded px-2 py-1 font-mono text-sm"
          autoFocus
        />
        <button
          type="submit"
          disabled={executing}
          className="px-4 py-1 bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50 font-mono text-sm"
        >
          {executing ? "..." : "Run"}
        </button>
      </form>

      <div className="mt-4 text-xs text-gray-600">
        <p>Common commands:</p>
        <ul className="list-disc pl-5">
          <li>Windows: whoami, ipconfig, tasklist, dir</li>
          <li>Linux: whoami, ifconfig, ps aux, ls -la</li>
          <li>Special: screenshot, download [file], upload [file]</li>
        </ul>
      </div>
    </div>
  );
}
