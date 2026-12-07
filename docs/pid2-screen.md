# PID-2 screen routine

Register this routine with `caduceus enable` on standard input or with an attended `POST /api/v1/pid2/enable` request. Registrations persist across boots; runtime state clears when the boot ID changes.

```json
{
  "schema": "caduceus.pid2.routine.v1",
  "intent_id": "homesi-screen",
  "transition": "enable",
  "version": "1.0.0",
  "timestamp": "2026-10-27T00:00:00Z",
  "routine": {
    "routine_id": "screen",
    "stages": [
      {"line": "gpu-ready", "needs": [{"kind": "await-device", "properties": {"SUBSYSTEM": "drm"}}]},
      {"line": "display-observed", "needs": [
        {"kind": "await-line", "line": "gpu-ready", "value": "true"},
        {"kind": "observe", "observer": "drm-connector", "pattern": "*-HDMI-*"}
      ]},
      {"line": "seat-chosen", "select": {"line": "display-observed", "map": {"present": "screen", "absent": "headless"}}},
      {"line": "sway-released", "actions": [
        {"unit": "sddm.service", "when_line": "seat-chosen", "when_value": "screen"},
        {"unit": "sway-seat.service", "when_line": "seat-chosen", "when_value": "headless"}
      ]},
      {"line": "sunshine-keyed", "needs": [
        {"kind": "await-line", "line": "sway-released", "value": "true"},
        {"kind": "await-ready", "unit": "hometv-sway-session.target"}
      ], "actions": [
        {"unit": "sunshine@screen.service", "when_line": "seat-chosen", "when_value": "screen"},
        {"unit": "sunshine@headless.service", "when_line": "seat-chosen", "when_value": "headless"}
      ]}
    ]
  }
}
```

The routine uses the active state of `hometv-sway-session.target` as its Sway readiness signal. It observes that target without starting it. If the target is inactive or its state is unavailable, the routine waits rather than starting Sunshine.

The PID-2 HTTP read doors are `GET /api/v1/pid2/list` and `GET /api/v1/pid2/status/<routine-or-unit>`. Mutations use `POST /api/v1/pid2/<verb>` with a Caduceus request envelope and require administrative authorization. `enable` receives the routine envelope itself. For `disable`, `hold`, `release`, `start`, `stop`, `restart`, and `answer`, `payload` carries the target or answer. The CLI exposes `enable`, `disable`, `hold`, `release`, `start`, `stop`, `restart`, `status`, and `list` on HomeSI and HomeServer. A successful queue receipt is not evidence that a unit is running: readback reports the row and the separately observed staff state.
