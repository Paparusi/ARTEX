"use client";

import { useEffect, useState } from "react";

interface Plugin {
  id: string;
  slug: string;
  name: string;
  description?: string;
  owner_id: number;
  enabled: boolean;
  active_version_id?: string;
  created_at: string;
  updated_at: string;
}

export default function PluginsPage() {
  const [plugins, setPlugins] = useState<Plugin[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchPlugins();
  }, []);

  const fetchPlugins = async () => {
    try {
      setLoading(true);
      const res = await fetch("/api/plugins");
      if (!res.ok) throw new Error("Failed to fetch plugins");
      const data = await res.json();
      setPlugins(data || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  };

  if (loading) return <div className="p-6">Loading plugins...</div>;
  if (error) return <div className="p-6 text-red-600">Error: {error}</div>;

  return (
    <div className="p-6">
      <div className="flex justify-between items-center mb-6">
        <h1 className="text-2xl font-bold">Custom Tools & Plugins</h1>
        <button
          onClick={() => {
            /* TODO: open upload dialog */
          }}
          className="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700"
        >
          Upload Plugin
        </button>
      </div>

      {plugins.length === 0 ? (
        <div className="text-gray-500 text-center py-10">
          No plugins yet. Upload your first tool to get started.
        </div>
      ) : (
        <div className="grid gap-4">
          {plugins.map((plugin) => (
            <div
              key={plugin.id}
              className="border rounded-lg p-4 hover:shadow-md transition"
            >
              <div className="flex justify-between items-start">
                <div>
                  <h3 className="font-semibold text-lg">{plugin.name}</h3>
                  <p className="text-gray-600 text-sm">{plugin.slug}</p>
                  {plugin.description && (
                    <p className="text-gray-700 mt-2">{plugin.description}</p>
                  )}
                </div>
                <div className="text-right">
                  <span
                    className={`inline-block px-3 py-1 rounded-full text-sm font-medium ${
                      plugin.enabled
                        ? "bg-green-100 text-green-800"
                        : "bg-gray-100 text-gray-800"
                    }`}
                  >
                    {plugin.enabled ? "Enabled" : "Disabled"}
                  </span>
                </div>
              </div>
              <div className="mt-4 flex gap-2">
                <button
                  onClick={() => {
                    /* TODO: open detail page */
                  }}
                  className="px-3 py-1 text-sm border rounded hover:bg-gray-50"
                >
                  Versions
                </button>
                <button
                  onClick={() => {
                    /* TODO: open runs page */
                  }}
                  className="px-3 py-1 text-sm border rounded hover:bg-gray-50"
                >
                  Runs
                </button>
                <button
                  onClick={() => {
                    /* TODO: toggle enabled */
                  }}
                  className="px-3 py-1 text-sm border rounded hover:bg-gray-50"
                >
                  {plugin.enabled ? "Disable" : "Enable"}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
