import { afterEach, expect, it, vi } from "vitest";
import { pollDeploymentStatus } from "./deployment-polling";

afterEach(() => vi.useRealTimers());

it("keeps refreshing unchanged status and recovers after a failed refresh", async () => {
  vi.useFakeTimers();
  const refresh = vi.fn().mockResolvedValue(undefined);
  const stop = pollDeploymentStatus(refresh);
  await vi.advanceTimersByTimeAsync(9000);
  expect(refresh).toHaveBeenCalledTimes(3);
  refresh.mockRejectedValueOnce(new Error("offline"));
  await vi.advanceTimersByTimeAsync(6000);
  expect(refresh).toHaveBeenCalledTimes(5);
  stop();
  await vi.advanceTimersByTimeAsync(6000);
  expect(refresh).toHaveBeenCalledTimes(5);
});

it("does not overlap requests or reschedule after leaving during a refresh", async () => {
  vi.useFakeTimers();
  let finish!: () => void;
  const refresh = vi.fn(
    () =>
      new Promise<void>((resolve) => {
        finish = resolve;
      }),
  );
  const stop = pollDeploymentStatus(refresh);
  await vi.advanceTimersByTimeAsync(12000);
  expect(refresh).toHaveBeenCalledTimes(1);
  stop();
  finish();
  await vi.advanceTimersByTimeAsync(12000);
  expect(refresh).toHaveBeenCalledTimes(1);
});
