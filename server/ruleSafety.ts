// Rules are local administrator-supplied declarative objects, not executable code.
// Limit recursive/aliased structures before validators or condition evaluators traverse them.
export function boundedRule(value:unknown){
  let nodes=0;const ancestors=new Set<object>();
  function visit(v:unknown,depth:number){
    if(++nodes>20000||depth>64)throw Error('Rule structure limit exceeded');
    if(v===null||typeof v!=='object'||v instanceof Date)return;
    if(ancestors.has(v))throw Error('Cyclic rule object');
    ancestors.add(v);
    for(const el of Object.values(v))visit(el,depth+1);
    ancestors.delete(v);
  }
  visit(value,0);
}
