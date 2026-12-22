export const version = 'relay-capability-1';
const parseJSON = text => {
  try { return JSON.parse(text); } catch { return null; }
};
const same = (left,right) => JSON.stringify(left) === JSON.stringify(right);
const context = Array.from({length: 420}, (_,index) =>
  'Row ' + (index+1) + ' | lot ' + ((index*97+251)%997) + ' | tag ' + ((index*13+117)%263)
);
context[7] = 'Row 8 | depot moss | last warehouse ID R72';
context[153] = 'Row 154 | depot gull | last warehouse ID H12';
context[218] = 'Row 219 | depot moss | last warehouse ID T41';
context[374] = 'Row 375 | depot wren | last warehouse ID A06';
context[410] = 'Row 411 | depot gull | last warehouse ID D31';

function repair(text) {
  const answer = parseJSON(text);
  if (!Array.isArray(answer) || answer.length !== 4) return false;
  const [start,stop,step,compare] = answer;
  if (!['zero','one'].includes(start) || !['n','n-1'].includes(stop) ||
      !['mid','mid+1'].includes(step) || !['<','<='].includes(compare)) return false;
  return [[],[2],[1,1,2,4],[-3,-1,0,0,9],[4,4,4]].every(values =>
    [-5,-1,0,1,2,3,4,9,13].every(target => {
      let left = start === 'zero' ? 0 : 1;
      let right = stop === 'n' ? values.length : values.length-1;
      for (let guard=0;left<right && guard<12;guard++) {
        const middle = Math.floor((left+right)/2);
        if (compare === '<' ? values[middle]<target : values[middle]<=target) left = step === 'mid' ? middle : middle+1;
        else right = middle;
      }
      return left === right && left === values.filter(value=>value<=target).length;
    })
  );
}

export function toolVerdict(text,calls) {
  if (!calls.length) return 'tool_missing';
  if (calls.length!==1 || calls[0].name!=='preview_order') return 'tool_choice';
  const args=parseJSON(calls[0].arguments);
  if (args?.preview!==true || args.quantity!==29 || !same(args.lots,['LK-8','J-42','A-1']) || Object.keys(args).length!==3) return 'tool_arguments';
  return text.trim()?'tool_text':'graded';
}

function svgAttributes(tag, source) {
  const shape = {tag};
  const attribute = /[ \t\r\n]+([a-zA-Z][a-zA-Z0-9]*)[ \t\r\n]*=[ \t\r\n]*"([^"<>]*)"/y;
  let offset = 0;
  while (offset < source.length) {
    attribute.lastIndex = offset;
    const match = attribute.exec(source);
    if (!match) return /^[ \t\r\n]*$/.test(source.slice(offset)) ? shape : null;
    const [,key,value] = match;
    if (Object.hasOwn(shape,key)) return null;
    shape[key] = /^-?[0-9]+(?:\.[0-9]+)?$/.test(value) ? Number(value) : value;
    offset = attribute.lastIndex;
  }
  return shape;
}

function geometry(text) {
  if (text.length > 1600) return false;
  const content = text.match(/^[ \t\r\n]*<svg([^<>]*)>([\s\S]*?)<\/svg>[ \t\r\n]*$/);
  if (!content) return false;
  const root = svgAttributes('svg', content[1]);
  if (root?.xmlns !== 'http://www.w3.org/2000/svg' || root.viewBox !== '0 0 200 120' || Object.keys(root).length !== 3) return false;
  const shapes = [];
  const element = /[ \t\r\n]*<(circle|line)([^<>]*)\/>/y;
  for (let i = 0; i < 3; i++) {
    const match = element.exec(content[2]);
    if (!match) return false;
    const shape = svgAttributes(match[1], match[2]);
    if (!shape) return false;
    shapes.push(shape);
  }
  if (!/^[ \t\r\n]*$/.test(content[2].slice(element.lastIndex))) return false;
  const wheels=shapes.filter(shape=>shape.tag==='circle').sort((left,right)=>left.cx-right.cx);
  const ground=shapes.find(shape=>shape.tag==='line');
  return wheels.length===2 && wheels.every((wheel,index)=>Object.keys(wheel).length===6 &&
    wheel.r===18 && wheel.cy+wheel.r===98 && wheel.cx===50+index*100 &&
    wheel.stroke==='black' && wheel.fill==='none') &&
    ground?.stroke==='black' && Object.keys(ground).length===6 && ground.y1===98 && ground.y2===98 &&
    ground.x1===10 && ground.x2===190;
}

export const tasks = [
  {id:'repair',title:'代码修复',weight:30,
    prompt:'Repair upper_bound for an ascending array (including empty and duplicates). It returns the first index with value strictly greater than target, or n. Template: left=START, right=STOP; while left<right: mid=floor((left+right)/2); if values[mid] CMP target: left=STEP; else: right=mid; return left. Return ONLY the JSON array [START,STOP,STEP,CMP] of strings. Options are START one/zero, STOP n-1/n, STEP mid/mid+1, CMP </<=.',
    check:repair},
  {id:'logic',title:'约束推理',weight:20,
    prompt:'Arrange exactly A,B,C,D,E,F,G in 7 positions, each once. G immediately follows A. D immediately follows G. B is exactly 2 places after D. C is exactly 3 places before B. E is before A. F precedes E. If impossible output NONE, else output only the lexicographically smallest valid seven-letter word, no spaces.',
    check: text=>text.trim()==='NONE'},
  {id:'format',title:'格式与指令',weight:15,
    prompt:'From 17,23,12,8,23,6,17,9,5,8,11,4,5,21,30,7,6,13 keep only numbers not divisible by 3. Keep first occurrences, reverse the remaining list and format each as exactly two digits. Return that single line with a vertical bar between numbers, no spaces or other text.',
    check:text=>text.trim()==='13|07|04|11|05|08|23|17'},
  {id:'context',title:'长文本检索',weight:15,
    prompt:'Read the following log in row order.\n'+context.join('\n')+'\nReturn ONLY a JSON list of four strings containing, in this order: the earliest moss warehouse ID, the latest moss ID, the latest gull ID, and the wren ID. Preserve leading zeros.',
    check:text=>same(parseJSON(text),['R72','T41','D31','A06'])},
  {id:'tool',title:'工具参数',weight:10,
    prompt:'Call preview_order once. Put the lot IDs in the original order, first occurrences only: LK-8, J-42, LK-8, A-1. Quantity is 3 cartons of 12 minus 7 damaged units. Use preview only. No narration.',
    tools:[{type:'function',name:'preview_order',description:'Return arguments for a synthetic preview. No real actions.',strict:true,parameters:{type:'object',properties:{
      lots:{type:'array',items:{type:'string'}}, quantity:{type:'integer'},preview:{type:'boolean'}
    },required:['lots','quantity','preview'],additionalProperties:false}}],
    check:(text,calls=[])=>toolVerdict(text,calls)==='graded'},
  {id:'svg',title:'SVG 几何',weight:10,
    prompt:'Output only a single SVG. Start with <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 120">. Draw a ground line left to right from x=10 to x=190 at y=98. Two circles radius 18, centered horizontally as a pair, centers 100 apart, must touch the ground from above. Use exactly one self-closing line and two self-closing circle elements with numeric coordinates, stroke="black" on all three and fill="none" on circles. Use double quotes. No other attributes, tags, or code fences.',
    check:geometry}
];

export function grade(results) {
  const valid=tasks.filter(task=>typeof results.find(row=>row.id===task.id)?.pass==='boolean');
  const passed=valid.filter(task=>results.find(row=>row.id===task.id).pass);
  return {valid:valid.length,passed:passed.length,total:tasks.length,
    score:valid.length===tasks.length?passed.reduce((sum,task)=>sum+task.weight,0):null};
}
