// Typed client for the control plane API.
//
// The panel never invents behaviour: everything it shows comes from these three
// routes, which is the point of an API-first control plane.

export type Slot = {
  id: string;
  account: string;
  clone: string;
  fullName: string;
  createdAt: string;
  done: boolean;
  doneAt?: string;
  hold: boolean;
  link?: string;
  missing: boolean;
  runnable: boolean;
};

export type Filter = "all" | "todo" | "done";

type SlotsResponse = { slots: Slot[]; total: number };

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) {
        detail = body.error;
      }
    } catch {
      // keep the status text
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export async function fetchSlots(): Promise<Slot[]> {
  const body = await request<SlotsResponse>("/slots?filter=all");
  return body.slots;
}

export async function markSlot(id: string, done: boolean): Promise<Slot> {
  return request<Slot>(`/slots/${encodeURIComponent(id)}/${done ? "mark" : "unmark"}`, {
    method: "POST",
  });
}

export async function setHold(id: string, hold: boolean): Promise<Slot> {
  return request<Slot>(`/slots/${encodeURIComponent(id)}/hold`, {
    method: "POST",
    body: JSON.stringify({ hold }),
  });
}
