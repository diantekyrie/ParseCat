// Minimal, surgical config: catches the exact class of bug that shipped on
// #123 (an undefined identifier referenced only inside a callback, which
// bypasses TypeScript-less build/test and only throws at runtime) -- not a
// general style/lint pass. Arch's review on #123 verified these two rules
// alone are clean against this codebase; deliberately not pulling in
// eslint:recommended or any stylistic rule set on top of that.
module.exports = {
  root: true,
  env: { browser: true, es2021: true, node: true },
  parserOptions: { ecmaVersion: 2021, sourceType: "module", ecmaFeatures: { jsx: true } },
  // react-hooks is registered (not enabled) only so the codebase's existing
  // `eslint-disable-next-line react-hooks/exhaustive-deps` comments resolve
  // to a real rule instead of erroring as unknown -- that rule itself stays
  // off, out of scope for this fix.
  plugins: ["react", "react-hooks"],
  rules: {
    "no-undef": "error",
    "react/jsx-no-undef": "error",
  },
  settings: { react: { version: "detect" } },
};
