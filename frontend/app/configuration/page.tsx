"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";

// Empty editor deliberately avoids presenting fixture data as Running config.
export default function ConfigurationPage() {
  const [editor, setEditor] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  function parse() {
    const value: unknown = JSON.parse(editor);
    if (value === null || Array.isArray(value) || typeof value !== "object") {
      throw new Error("Cấu hình phải là một JSON object, không phải array hoặc giá trị đơn.");
    }
    return value;
  }

  function check(format = false) {
    try {
      const value = parse();
      if (format) setEditor(JSON.stringify(value, null, 2));
      setError("");
      setNotice(format ? "Đã định dạng JSON." : "Cú pháp JSON hợp lệ. Chưa kiểm tra schema và quy tắc cấu hình của Engine.");
    } catch (cause) {
      setNotice("");
      setError(cause instanceof Error ? cause.message : "JSON không hợp lệ.");
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(editor);
      setError("");
      setNotice("Đã sao chép nội dung trình soạn thảo.");
    } catch {
      setNotice("");
      setError("Không truy cập được clipboard. Chọn nội dung trong trình soạn thảo rồi nhấn Ctrl+C.");
    }
  }

  function download() {
    try {
      const content = JSON.stringify(parse(), null, 2);
      const url = URL.createObjectURL(new Blob([content + "\n"], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "enel-configuration-draft.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setError("");
      setNotice("Đã xuất bản nháp JSON; chưa áp dụng lên NGFW.");
    } catch (cause) {
      setNotice("");
      setError(cause instanceof Error ? cause.message : "Không xuất được JSON.");
    }
  }

  return (
    <div className="configuration-page">
      <h1>Configuration JSON</h1>
      <p className="text-fw-muted mt-2 max-w-3xl">
        Xem và chỉnh sửa cấu hình NGFW bằng JSON. Bản nháp được lưu vào Candidate,
        kiểm tra bằng Validate, sau đó Commit để áp dụng thành Running.
      </p>
      <p className="text-fw-muted mt-2" role="note">
        Bản xem trước · Chưa kết nối NGFW Engine. Bạn có thể dán JSON, kiểm tra cú pháp,
        sao chép và tải bản nháp. Nội dung chỉ giữ trong trang này; rời trang sẽ mất bản nháp.
      </p>

      <div className="configuration-toolbar" aria-label="JSON editor actions">
        <Button variant="secondary" disabled={!editor} onClick={() => void copy()}>Copy to Clipboard</Button>
        <Button variant="outline" disabled={!editor.trim()} onClick={() => check(true)}>Format JSON</Button>
        <Button variant="outline" disabled={!editor.trim()} onClick={() => check()}>Check JSON syntax</Button>
        <Button variant="outline" disabled={!editor.trim()} onClick={download}>Download JSON</Button>
      </div>

      {error && <p className="text-fw-danger mb-3" role="alert">{error}</p>}
      <p className="text-fw-muted" role="status" aria-live="polite">{notice}</p>

      <label className="sr-only" htmlFor="configuration-json">Configuration JSON editor</label>
      <textarea
        id="configuration-json"
        className="configuration-json-editor"
        value={editor}
        onChange={(event) => { setEditor(event.target.value); setError(""); setNotice(""); }}
        placeholder="Dán cấu hình JSON đã xuất từ NGFW tại đây…"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        wrap="off"
      />

      <div className="configuration-toolbar" aria-label="Engine configuration actions">
        <Button variant="outline" disabled>Load Running</Button>
        <Button variant="outline" disabled>Load Candidate</Button>
        <Button disabled>Save to Candidate</Button>
        <Button variant="outline" disabled>Validate</Button>
        <Button variant="outline" disabled>Commit</Button>
        <Button variant="outline" disabled>Rollback</Button>
        <span className="text-fw-muted text-ui-meta">Cần kết nối API cấu hình NGFW để sử dụng.</span>
      </div>
    </div>
  );
}
