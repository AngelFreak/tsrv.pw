from playwright.sync_api import sync_playwright
from pathlib import Path
import sys
violations = 0
if len(sys.argv) < 2:
    raise SystemExit("Supply at least one staging URL")
with sync_playwright() as pw:
 b=pw.chromium.launch(channel='chrome',chromium_sandbox=True)
 for url in sys.argv[1:]:
  p=b.new_page(viewport=dict(width=1280,height=900),reduced_motion="reduce")
  p.on('pageerror',lambda e: print('ERROR',str(e)[:110]))
  p.on('console',lambda msg:print('CSP',msg.text[:100]) if 'Content Security Policy' in msg.text else None)
  response=p.goto(url,wait_until='domcontentloaded',timeout=20000)
  assert response.status==200, url
  p.locator('footer a[href="mailto:site@tsrv.pw"]').first.wait_for(timeout=5000)
  p.wait_for_timeout(650)
  p.evaluate(Path(__file__).with_name('node_modules').joinpath('axe-core/axe.min.js').read_text())
  r=p.evaluate("""async()=>{let r=await axe.run({runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}});return r.violations.map(v=>[v.id,v.nodes.length,v.nodes.slice(0,3).map(n=>n.target.join(' '))])}""")
  violations += len(r)
  print(url,r,flush=True)
  p.close()
if violations: raise SystemExit(f"{violations} accessibility checks failed")
