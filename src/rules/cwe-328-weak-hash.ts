export const checkCWE328WeakHash = (expressionText: string): boolean => {
  return (
    expressionText === "createHash" || expressionText.endsWith(".createHash")
  );
};

export const isIncludeWeakAlgorithm = (argText: string) => {
  const weakAlgorithms = [
    "'md5'",
    '"md5"',
    "`md5`",
    "'sha1'",
    '"sha1"',
    "`sha1`",
  ];

  return weakAlgorithms.some((algo) => argText.includes(algo));
};
