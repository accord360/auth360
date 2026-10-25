/** Continue through unchanged responses, without overlapping refreshes. */
export function pollDeploymentStatus(refresh: () => Promise<unknown>) {
  let cancelled = false;
  let timer: ReturnType<typeof setTimeout>;
  async function tick() {
    try {
      await refresh();
    } catch {
      // A transient network failure must not permanently stop status updates.
    } finally {
      if (!cancelled) timer = setTimeout(() => void tick(), 3000);
    }
  }
  timer = setTimeout(() => void tick(), 3000);
  return () => {
    cancelled = true;
    clearTimeout(timer);
  };
}
