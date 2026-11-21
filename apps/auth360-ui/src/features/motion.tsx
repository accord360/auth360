import { useEffect, type ReactNode } from "react";
import { motion, useAnimate, useReducedMotion } from "motion/react";

/** Content remains fully visible in SSR and without JavaScript. */
export function AnimatedContent({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  const [scope, animate] = useAnimate<HTMLDivElement>();
  const reducedMotion = useReducedMotion();
  useEffect(() => {
    if (reducedMotion) return;
    const animation = animate(
      scope.current,
      { opacity: [0.88, 1], y: [10, 0] },
      {
        duration: 0.35,
        ease: [0.22, 1, 0.36, 1],
      },
    );
    return () => animation.stop();
  }, [animate, reducedMotion, scope]);
  return (
    <motion.div ref={scope} className={className}>
      {children}
    </motion.div>
  );
}
