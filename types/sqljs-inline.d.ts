// sql.js ships its types for the package root only; this build embeds the WebAssembly
// binary in the JavaScript file, so it works the same in Node and in the browser.
declare module 'sql.js/dist/sql-wasm-inline.js' {
  const initSqlJs: () => Promise<unknown>;
  export default initSqlJs;
}
