export const palettes = ["emerald", "indigo", "amber", "slate"] as const;
export type Palette = (typeof palettes)[number];
export const themeBootstrap = `(function(){var t,p;try{t=localStorage.getItem('auth360-theme');p=localStorage.getItem('auth360-palette');}catch{}document.documentElement.dataset.theme=(t==='light'||t==='dark')?t:(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');if(${JSON.stringify(palettes)}.includes(p))document.documentElement.dataset.palette=p;})();`;
