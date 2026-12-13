export function AuthMark({ src = "/favicon.svg", size = 36 }: { src?: string; size?: number }) {
  return (
    <span className="auth-mark" aria-hidden="true">
      <img src={src} alt="" width={size} height={size} />
      <img
        src={src.replace(/favicon\.svg$/, "favicon-dark.svg")}
        alt=""
        width={size}
        height={size}
      />
    </span>
  );
}
