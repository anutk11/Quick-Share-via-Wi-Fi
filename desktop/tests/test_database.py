from database_manager import DatabaseManager


def make_db(tmp_path):
    return DatabaseManager(str(tmp_path / 'chat.db'))


def test_same_id_updates_name_and_ip(tmp_path):
    db = make_db(tmp_path)
    db.add_or_update_contact('peer-1', 'מחשב 1', '192.168.1.10')
    db.add_or_update_contact('peer-1', 'מחשב 1 חדש', '192.168.1.11')
    contacts = db.get_contacts()
    assert len(contacts) == 1
    assert contacts[0]['name'] == 'מחשב 1 חדש'
    assert contacts[0]['ip'] == '192.168.1.11'


def test_new_device_on_reused_ip_does_not_inherit_history(tmp_path):
    """באג 1: מחשב B שקיבל את הכתובת של A לא יורש את השיחות של A (ולא קורס)."""
    db = make_db(tmp_path)
    db.add_or_update_contact('A', 'Alice-PC', '192.168.137.5')
    db.save_message('A', True, 'text', 'hi A')
    db.add_or_update_contact('B', 'Bob-PC', '192.168.137.5')
    ids = sorted(c['id'] for c in db.get_contacts())
    assert ids == ['A', 'B']
    assert [m['content'] for m in db.get_chat_history('A')] == ['hi A']
    assert db.get_chat_history('B') == []


def test_manual_contact_merges_into_real_id(tmp_path):
    db = make_db(tmp_path)
    db.add_or_update_contact('manual_10.0.0.2', 'דני', '10.0.0.2')
    db.save_message('manual_10.0.0.2', True, 'text', 'שלום')
    assert db.find_manual_contact_by_ip('10.0.0.2')['id'] == 'manual_10.0.0.2'
    db.merge_contact('manual_10.0.0.2', 'real-id')
    assert [c['id'] for c in db.get_contacts()] == ['real-id']
    assert db.get_contacts()[0]['name'] == 'דני'
    assert [m['content'] for m in db.get_chat_history('real-id')] == ['שלום']


def test_history_order_stable_within_same_second(tmp_path):
    db = make_db(tmp_path)
    db.add_or_update_contact('A', 'A', '1.1.1.1')
    for i in range(20):
        db.save_message('A', True, 'text', str(i))
    assert [m['content'] for m in db.get_chat_history('A')] == [str(i) for i in range(20)]


def test_secrets_not_exposed_to_ui(tmp_path):
    db = make_db(tmp_path)
    db.add_or_update_contact('A', 'A', '1.1.1.1')
    db.set_contact_secret('A', 'x' * 64, 'me', False)
    ui = db.get_contacts()[0]
    assert 'secret' not in ui and ui['paired'] is True and ui['confirmed'] is False
    assert db.get_contact('A')['secret'] == 'x' * 64
