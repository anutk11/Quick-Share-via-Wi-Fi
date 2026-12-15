"""תוכנת המחשב האמיתית, בלי חלון, לבדיקות התאימות של האפליקציה. פקודות ותשובות: שורות JSON."""
import json
import os
import sys

DESKTOP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', '..', 'desktop')
sys.path[:0] = [os.path.join(DESKTOP, 'tests'), DESKTOP]
import conftest  # noqa: E402,F401  (תחליף ל-eel)

out, sys.stdout = sys.stdout, sys.stderr
import main  # noqa: E402

main.RETRY_DELAYS = (0.1,) * 8
app = main.ChatApp(base_dir=sys.argv[1], start_services=False)
app.my_name = 'PC'
app.settings['ask_before_receive'] = False
app.sock.start_server()
app.port = app.sock.port


def reply(**data):
    out.write(json.dumps(data) + '\n')
    out.flush()


reply(id=app.my_id, port=app.port)
for line in sys.stdin:
    c = json.loads(line)
    if c['do'] == 'discover':
        app.on_peer_discovered(c['id'], 'Phone', '127.0.0.1', c['port'], 2, 'android', c.get('caps', ''))
        reply(ok=True)
    elif c['do'] == 'address':
        app.db.update_contact_address(c['id'], '127.0.0.1', c['port'])
        reply(ok=True)
    elif c['do'] == 'contact':
        contact = app.db.get_contact(c['id']) or {}
        reply(confirmed=bool(contact.get('confirmed')), secret=contact.get('secret') or '', caps=contact.get('caps') or '')
    elif c['do'] == 'send':
        ok = app._send_and_save(c['id'], '127.0.0.1', c['type'], c['content'])
        reply(ok=bool(ok), error=app.sock.last_send_error or '')
    elif c['do'] == 'history':
        items = [m for m in app.db.get_chat_history(c['id']) if not m['is_outgoing']]
        reply(count=len(items), last=items[-1]['content'] if items else '')
    elif c['do'] == 'ask':
        app.settings['ask_before_receive'] = True
        main.ui.__dict__['ask_receive'] = lambda q: app.answer_receive(q['id'], c['answer'])
        app.db.set_contact_trusted(c['id'], False)
        reply(ok=True)
