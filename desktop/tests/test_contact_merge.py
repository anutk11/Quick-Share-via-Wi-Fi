import os
import sys
import tempfile
import importlib.util
import socket
import threading

ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, ROOT)

spec = importlib.util.spec_from_file_location('database_manager', os.path.join(ROOT, 'database_manager.py'))
db_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db_module)

main_spec = importlib.util.spec_from_file_location('main', os.path.join(ROOT, 'main.py'))
main_module = importlib.util.module_from_spec(main_spec)
main_spec.loader.exec_module(main_module)

socket_spec = importlib.util.spec_from_file_location('socket_manager', os.path.join(ROOT, 'socket_manager.py'))
socket_module = importlib.util.module_from_spec(socket_spec)
socket_spec.loader.exec_module(socket_module)


def test_contact_merge_and_update():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = db_module.DatabaseManager(os.path.join(tmpdir, 'contacts.db'))
        db.add_or_update_contact('peer-1', 'מחשב 1', '192.168.1.10')
        db.add_or_update_contact('peer-1', 'מחשב 1 חדש', '192.168.1.11')
        contacts = db.get_contacts()
        assert len(contacts) == 1
        assert contacts[0]['name'] == 'מחשב 1 חדש'
        assert contacts[0]['ip'] == '192.168.1.11'


def test_select_contact_uses_stored_port():
    with tempfile.TemporaryDirectory() as tmpdir:
        app = main_module.ChatApp.__new__(main_module.ChatApp)
        app.current_chat_id = None
        app.current_chat_ip = None
        app.current_chat_port = None
        app.port = 5050
        app.db = db_module.DatabaseManager(os.path.join(tmpdir, 'contacts.db'))
        app._push_chat = lambda: None

        app.db.add_or_update_contact('peer-1', 'מחשב 1', '192.168.1.10', port=6000)
        app.select_contact('peer-1', '192.168.1.10')

        assert app.current_chat_port == 6000


def test_text_message_roundtrip():
    with tempfile.TemporaryDirectory() as tmpdir:
        server = socket_module.SocketManager(port=0, save_dir=tmpdir)
        received = []
        server.set_callback(lambda sender_ip, sender_id, sender_name, msg_type, content, sender_port=None: received.append((msg_type, content, sender_name)))
        server.start_server()
        try:
            success = server.send_data('127.0.0.1', 'text', 'שלום', 'sender-id', 'sender-name', port=server.port)
            assert success is True
            for _ in range(50):
                if received:
                    break
                threading.Event().wait(0.05)
            assert received[0][0] == 'text'
            assert received[0][1] == 'שלום'
        finally:
            server.stop_server()


def test_find_free_port_skips_busy_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(('127.0.0.1', 0))
        busy_port = sock.getsockname()[1]
        sock.listen(1)

        free_port = main_module.ChatApp._find_free_port(start_port=busy_port, max_attempts=3)
        assert free_port >= busy_port
    finally:
        sock.close()


def test_discovered_peer_updates_port_for_existing_contact():
    with tempfile.TemporaryDirectory() as tmpdir:
        app = main_module.ChatApp.__new__(main_module.ChatApp)
        app.my_id = 'my-id'
        app.my_name = 'me'
        app.port = 5050
        app.db = db_module.DatabaseManager(os.path.join(tmpdir, 'contacts.db'))
        app._push_contacts = lambda: None
        app.current_chat_id = None
        app.current_chat_ip = None
        app.current_chat_port = None
        app._resolve_contact_port = lambda *args, **kwargs: 5050

        app.db.add_or_update_contact('peer-1', 'מחשב 1', '192.168.1.10', port=5050)
        app.on_peer_discovered('peer-1', 'מחשב 1', '192.168.1.10', peer_port=6000)

        contacts = app.db.get_contacts()
        assert contacts[0]['port'] == 6000


test_contact_merge_and_update()
test_select_contact_uses_stored_port()
test_text_message_roundtrip()
test_find_free_port_skips_busy_port()
test_discovered_peer_updates_port_for_existing_contact()
print('contact merge test passed')
print('select contact port test passed')
print('text message roundtrip test passed')
print('free port selection test passed')
print('peer discovery port update test passed')
