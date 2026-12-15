"""תאימות לגרסה הקודמת: חברים שעוד לא עדכנו ממשיכים לעבוד מול הגרסה החדשה."""
import importlib.util
import os
import time

import pytest

OLD = os.path.join(os.path.dirname(__file__), '..', '..', 'src', 'socket_manager.py')
pytestmark = pytest.mark.skipif(not os.path.exists(OLD), reason="old version not available")


def load_old():
    spec = importlib.util.spec_from_file_location('old_socket_manager', OLD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_old_and_new_talk_both_ways(tmp_path):
    from test_app import make_app, wait_for
    new = make_app(tmp_path, 'NEW')
    old = load_old().SocketManager(port=0, save_dir=str(tmp_path / 'old'))
    got = []
    old.set_callback(lambda ip, sid, name, t, c, port=None: got.append((sid, t, c)))
    old.start_server()
    try:
        assert old.send_data('127.0.0.1', 'text', 'מהישן', 'old-id', 'OLD', port=new.port)
        assert wait_for(lambda: new.db.get_chat_history('old-id'))
        new.db.update_contact_address('old-id', '127.0.0.1', old.port)
        new.current_chat_id = 'old-id'
        assert new.send_text('מהחדש')
        assert wait_for(lambda: got)
        assert got[0] == (new.my_id, 'text', 'מהחדש')
        assert old.send_data('127.0.0.1', 'text', 'שוב', 'old-id', 'OLD', port=new.port)  # עדיין מתקבל
        assert wait_for(lambda: len(new.db.get_chat_history('old-id')) == 3)
    finally:
        old.stop_server()
        new.sock.stop_server()
