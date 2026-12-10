// @vitest-environment jsdom
import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  Collection,
  Value,
} from "../../../../../packages/customer-identity-console/src/presentation";
import { workflows } from "@auth360/customer-identity-console/workflows";

it("renders API audit timestamps, target and attribution with a missing actor", () => {
  const items = [
    {
      id: "event",
      action: "passkey.register",
      actor_id: null,
      target_id: "credential-target",
      plane: "protocol",
      occurred_at_seconds: 1796860800,
    },
  ];
  const table = (
    <Collection
      items={items}
      columns={workflows.audit_events.columns}
      search=""
      clearSearch={() => {}}
      actionControl={() => null}
    />
  );
  const html = renderToStaticMarkup(table);
  expect(html).toContain('dateTime="2026-12-10T00:00:00.000Z"');
  expect(html).toContain("Attribution plane");
  expect(html).toContain("credential-target");
  expect(html).toContain("Protocol");
  expect(html).toContain("—");
  expect(workflows.audit_events.columns).not.toContain("created_at");
  render(table);
  const time = document.querySelector("time")!;
  expect(time.textContent).not.toContain("Loading");
  expect(time.textContent).toContain("2026");
  expect(screen.getByText("credential-target")).toBeTruthy();
});
it("preserves unknown future attribution rather than inventing a label", () => {
  expect(renderToStaticMarkup(<Value field="plane" value="future-plane" />)).toContain(
    "future-plane",
  );
});

it("localizes audit attribution in Hindi", () => {
  document.documentElement.lang = "hi";
  try {
    expect(renderToStaticMarkup(<Value field="plane" value="administrator" />)).toContain(
      "व्यवस्थापक",
    );
  } finally {
    document.documentElement.lang = "en";
  }
});
