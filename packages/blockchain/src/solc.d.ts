declare module 'solc' {
  const solc: {
    compile(
      input: string,
      options?: { import?: (importPath: string) => { contents: string } | { error: string } },
    ): string;
    version?: () => string;
  };
  export default solc;
}
