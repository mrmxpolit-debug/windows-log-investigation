// CSV quoting alone does not prevent spreadsheet formula evaluation.
// Prefix potentially executable cells; use JSONL for byte-faithful evidence.
export function spreadsheetCell(value:unknown):string{
  const raw=String(value??'');
  return /^[\s\uFEFF]*[=+\-@]|^[\t\r\n]/u.test(raw)?"'"+raw:raw;
}
