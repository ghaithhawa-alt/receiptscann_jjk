import os, threading, time
os.environ["SECRET_KEY"]="test"; os.environ["SUPERADMIN_EMAIL"]="boss@test.de"; os.environ["SUPERADMIN_PASSWORD"]="test1234"
import app
app._send_email=lambda *a,**k: True
app._geo_lookup=lambda ip: {"country":"","city":""}
app.USERS['chef@test.de']={'name':'Chef','password':app._hash_passwort('pw12345678'),'plan':'pro','billing':'monthly','subscription_active':True,'role':'user','created':app.datetime.now().isoformat()}
app.FOLDERS['chef@test.de']={'1':{'name':'Januar','receipt_ids':[]}}
app.RECEIPTS['chef@test.de']=[{'id':1,'vendor':'CHEF-Beleg','date':'01.01.2026','net':84,'vat':16,'total':100,'category':'X','folder_id':None,'has_original':False}]
app.USERS['ma@test.de']={'name':'Anna','password':'','role':'employee','boss':'chef@test.de','employee_folder':'1','plan':'employee','billing':'employee','subscription_active':True,'receipts_used':0,'receipts_limit':999999,'created':app.datetime.now().isoformat()}
app.RECEIPTS['ma@test.de']=[{'id':1,'vendor':'MITARBEITER-Beleg','date':'02.01.2026','net':42,'vat':8,'total':50,'category':'Y','folder_id':None,'has_original':False}]
threading.Thread(target=lambda: app.app.run(port=5580, use_reloader=False), daemon=True).start()
time.sleep(4)
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    br=p.chromium.launch()
    ctx=br.new_context(viewport={'width':1280,'height':900})
    pg=ctx.new_page()
    errs=[]; pg.on('pageerror', lambda e: errs.append(str(e)[:120]))
    pg.on('dialog', lambda d: d.accept())  # uiConfirm automatisch bestätigen
    pg.goto('http://localhost:5580/login', wait_until='networkidle')
    pg.evaluate("""async()=>{await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:'chef@test.de',password:'pw12345678'})});}""")
    time.sleep(0.4)
    code=app.SECURITY_CODES['chef@test.de']['code']
    pg.evaluate(f"""async()=>{{await fetch('/api/verify-code',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{email:'chef@test.de',code:'{code}'}})}});}}""")
    time.sleep(0.4)
    pg.goto('http://localhost:5580/dashboard', wait_until='networkidle'); time.sleep(1.5)
    # Beide Belege sichtbar?
    txt=pg.evaluate("document.body.innerText")
    print("  Chef-Beleg sichtbar:", 'CHEF-Beleg' in txt)
    print("  Mitarbeiter-Beleg sichtbar:", 'MITARBEITER-Beleg' in txt)
    print("  'von Anna'-Vermerk:", 'Anna' in txt)
    # Mitarbeiter-Beleg löschen (der mit employee_email)
    geloescht = pg.evaluate("""async () => {
        // finde den Mitarbeiter-Beleg in der JS-Liste
        var ma = receipts.find(r => r.vendor === 'MITARBEITER-Beleg');
        if(!ma) return 'nicht gefunden';
        await deleteReceipt(ma.id, ma.employee_email);
        return 'ok';
    }""")
    time.sleep(1)
    print("  Löschen ausgeführt:", geloescht=='ok')
    txt2=pg.evaluate("document.body.innerText")
    print("  Mitarbeiter-Beleg aus Ansicht weg:", 'MITARBEITER-Beleg' not in txt2)
    print("  Chef-Beleg noch da:", 'CHEF-Beleg' in txt2)
    # Serverseitig wirklich weg?
    print("  Server: Mitarbeiter-Beleg gelöscht:", not any(r['vendor']=='MITARBEITER-Beleg' for r in app.RECEIPTS['ma@test.de']))
    print("  Server: Chef-Beleg unberührt:", any(r['vendor']=='CHEF-Beleg' for r in app.RECEIPTS['chef@test.de']))
    print("  Keine JS-Fehler:", len(errs)==0)
    for e in errs[:3]: print("   FEHLER:", e)
    br.close()
