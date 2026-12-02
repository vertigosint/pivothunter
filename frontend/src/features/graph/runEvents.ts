import { type RunEventMessage } from "../../api/client";

const PIVOT_EVENTS = new Set(["pivot_planned", "pivot_executing", "pivot_result", "pivot_skipped"]);

function ids(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((id): id is string => typeof id === "string") : [];
}

/** Entity ids an event is about: what the graph should light up when it is hovered/replayed. */
export function eventEntities(event: RunEventMessage): string[] {
  const out: string[] = [];
  if (typeof event.data.entity_id === "string") out.push(event.data.entity_id);
  out.push(...ids(event.data.new_entity_ids));
  return out;
}

/** The indicator a pivot event started from (its input), if the event is a pivot step. */
export function eventInput(event: RunEventMessage): string | null {
  return PIVOT_EVENTS.has(event.event_type) && typeof event.data.entity_id === "string"
    ? event.data.entity_id
    : null;
}

/** What a pivot found: its new entities and links (lit as results, apart from the input). */
export function eventOutputs(event: RunEventMessage): string[] {
  return [...ids(event.data.new_entity_ids), ...ids(event.data.new_relationship_ids)];
}

/** Event fields are JSON from the API: render only strings and numbers, as text. */
export function eventText(value: unknown): string {
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}
