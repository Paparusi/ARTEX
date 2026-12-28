"use client";

import { useEffect, useState } from "react";

interface C2Profile {
  id: string;
  name: string;
  framework: string;
  config: Record<string, any>;
  created_at: string;
}

export default function C2ProfilesPage() {
  const [profiles, setProfiles] = useState<C2Profile[]>([]);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);

  useEffect(() => {
    fetchProfiles();
  }, []);

  const fetchProfiles = async () => {
    try {
      setLoading(true);
      const res = await fetch("/api/c2-profiles");
      if (res.ok) {
        setProfiles(await res.json());
      }
    } finally {
      setLoading(false);
    }
  };

  const handleCreateProfile = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const formData = new FormData(e.currentTarget);

    const res = await fetch("/api/c2-profiles", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: formData.get("name"),
        framework: formData.get("framework"),
        config: {
          listener_host: formData.get("listener_host"),
          listener_port: formData.get("listener_port"),
          teamserver_url: formData.get("teamserver_url"),
          username: formData.get("username"),
          password: formData.get("password"),
        },
      }),
    });

    if (res.ok) {
      setShowForm(false);
      fetchProfiles();
      (e.target as HTMLFormElement).reset();
    }
  };

  if (loading) return <div className="p-6">Loading profiles...</div>;

  return (
    <div className="p-6">
      <div className="flex justify-between items-center mb-6">
        <h1 className="text-2xl font-bold">C2 Profiles</h1>
        <button
          onClick={() => setShowForm(!showForm)}
          className="px-4 py-2 bg-red-600 text-white rounded hover:bg-red-700"
        >
          {showForm ? "Cancel" : "New Profile"}
        </button>
      </div>

      {showForm && (
        <form onSubmit={handleCreateProfile} className="border p-4 rounded mb-6 max-w-2xl">
          <div className="grid grid-cols-2 gap-4 mb-4">
            <input name="name" placeholder="Profile Name" required className="border rounded p-2" />
            <select name="framework" required className="border rounded p-2">
              <option value="">Select Framework</option>
              <option value="metasploit">Metasploit</option>
              <option value="cobalt_strike">Cobalt Strike</option>
              <option value="sliver">Sliver</option>
            </select>
            <input name="listener_host" placeholder="Listener Host" required className="border rounded p-2" />
            <input name="listener_port" placeholder="Listener Port" required className="border rounded p-2" />
            <input name="teamserver_url" placeholder="Teamserver URL (for Beacon)" className="border rounded p-2" />
            <input name="username" placeholder="Username" className="border rounded p-2" />
            <input name="password" type="password" placeholder="Password" className="border rounded p-2" />
          </div>
          <button type="submit" className="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700">
            Create
          </button>
        </form>
      )}

      <div className="grid gap-4">
        {profiles.length === 0 ? (
          <div className="text-gray-500 text-center py-10">No C2 profiles configured</div>
        ) : (
          profiles.map((profile) => (
            <div key={profile.id} className="border rounded p-4 hover:shadow-md transition">
              <div className="flex justify-between items-start">
                <div>
                  <h3 className="font-semibold text-lg">{profile.name}</h3>
                  <p className="text-gray-600 text-sm">{profile.framework}</p>
                </div>
                <span className="px-3 py-1 rounded-full text-sm font-medium bg-blue-100 text-blue-800">
                  {profile.framework.toUpperCase()}
                </span>
              </div>
              <div className="mt-2 text-sm text-gray-600">
                <p>Listener: {profile.config.listener_host}:{profile.config.listener_port}</p>
              </div>
              <div className="mt-4 flex gap-2">
                <button className="px-3 py-1 text-sm border rounded hover:bg-gray-50">
                  Generate Payload
                </button>
                <button className="px-3 py-1 text-sm border rounded hover:bg-gray-50">
                  View Sessions
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
