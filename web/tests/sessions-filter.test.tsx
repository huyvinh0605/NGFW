import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { act, create } from "react-test-renderer";
import { SessionsPage } from "../src/App.tsx";
import { normalizeSessionPage } from "../src/runtimeData.ts";

test("sessions default to FORWARD and place the direction select beside decision", () => {
  const sessions = normalizeSessionPage({ items: [
    { session_id: "forward", connection_type: "FORWARD", client_ip: "192.168.10.10", server_ip: "10.20.0.10" },
    { session_id: "input", connection_type: "IN", client_ip: "192.168.100.254", server_ip: "192.168.100.1" },
    { session_id: "output", connection_type: "OUT", client_ip: "192.168.5.138", server_ip: "185.125.190.57" },
  ] });
  let followed = "", stopped = false;
  const props = { sessions, onTerminate: async () => false, onNeedAccess: () => {}, onFollow: (id: string) => { followed = id; } };
  let selected = "";
  const renderer = create(<SessionsPage {...props} onConnectionType={value => { selected = value; }}/>);
  const root = renderer.root;
  const decision = root.findByProps({ "aria-label": "Lọc decision" });
  const direction = root.findByProps({ "aria-label": "Lọc loại kết nối" });
  assert.equal(direction.props.value, "FORWARD");
  assert.equal(direction.parent, decision.parent);
  assert.deepEqual(direction.findAllByType("option").map(option => option.props.value), ["FORWARD", "IN", "OUT", "ALL"]);
  assert.equal(root.findAllByProps({ className: "clickable-row" }).length, 1);
  assert.match(JSON.stringify(renderer.toJSON()), /192\.168\.10\.10/);
  assert.doesNotMatch(JSON.stringify(renderer.toJSON()), /192\.168\.100\.254/);
  act(() => root.findByProps({ title: "Theo dõi forward" }).props.onClick({ stopPropagation: () => { stopped = true; } }));
  assert.equal(followed, "forward"); assert.equal(stopped, true);
  act(() => direction.props.onChange({ target: { value: "IN" } }));
  assert.equal(selected, "IN");
  act(() => renderer.update(<SessionsPage {...props} connectionType="IN"/>));
  assert.match(JSON.stringify(renderer.toJSON()), /192\.168\.100\.254/);
  assert.doesNotMatch(JSON.stringify(renderer.toJSON()), /192\.168\.10\.10/);
  act(() => renderer.update(<SessionsPage {...props} connectionType="OUT"/>));
  assert.match(JSON.stringify(renderer.toJSON()), /185\.125\.190\.57/);
  act(() => renderer.update(<SessionsPage {...props} connectionType="ALL"/>));
  assert.equal(root.findAllByProps({ className: "clickable-row" }).length, 3);
  renderer.unmount();
});
