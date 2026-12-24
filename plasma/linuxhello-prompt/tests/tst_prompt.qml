// What the passkey prompt shows and does, with a request the test controls. Run by tests/window.rs,
// which also puts a stand-in for the Agent Link on the import path, for Main.qml.
import QtQuick
import QtTest
import "../qml"

TestCase {
    id: test
    name: "Prompt"
    width: 600
    height: 900
    when: windowShown
    visible: true

    Component {
        id: fakeRequest
        QtObject {
            property string website: "bank.example"
            property string phase: "waiting"
            property bool fingerprint: false
            property bool pin: false
            property string accountsJson: ""
            property int chosen: -1
            property bool secondPasskey: false
            property var calls: []
            property int asked: 0
            function choose(number) { calls.push("choose " + number); }
            function askMethods() { asked++; }
            function refuse() { calls.push("refuse"); phase = "sending"; }
            function sendPin(pin) { calls.push("pin " + pin); phase = "sending"; }
        }
    }
    Component { id: promptItem; Prompt { width: 440 } }
    Component { id: finishedSpy; SignalSpy { signalName: "finished" } }

    function show(properties) {
        var request = createTemporaryObject(fakeRequest, test, properties || {});
        return createTemporaryObject(promptItem, test, { request: request });
    }

    function hint(properties) { return findChild(show(properties), "hint").text; }

    function test_the_window_shows_the_whole_website_name() {
        // The longest name a request may carry; its end says whose site it is.
        var name = "bank.example." + "a".repeat(253 - 26) + ".evil.example";
        compare(name.length, 253);
        var prompt = show({ website: name });
        var shown = findChild(prompt, "website");
        compare(shown.text, name);
        verify(!shown.truncated);
        verify(shown.lineCount > 1);
        verify(shown.contentWidth <= shown.width);
        verify(prompt.implicitHeight >= shown.contentHeight);
    }

    function test_the_website_is_shown_as_plain_text() {
        var shown = findChild(show({ website: "<b>bank</b>.example" }), "website");
        compare(shown.textFormat, Text.PlainText);
        var plain = findChild(show({ website: "bank.example" }), "website");
        verify(shown.contentWidth > plain.contentWidth, "the markup is visible as text");
    }

    function test_a_touch_is_asked_for_only_while_the_reader_runs() {
        verify(hint({ fingerprint: true, pin: true }).indexOf("Touch") === 0);
        verify(hint({ fingerprint: true }).indexOf("Touch") === 0);
        verify(hint({ pin: true }).indexOf("Touch") === -1);
        verify(hint({}).indexOf("Touch") === -1);
        verify(hint({ fingerprint: true, phase: "sent" }).indexOf("Touch") === -1);
    }

    function test_the_pin_field_is_there_only_when_a_pin_is_taken() {
        verify(!findChild(show({ fingerprint: true }), "field").visible);
        var prompt = show({ pin: true });
        var field = findChild(prompt, "field");
        verify(field.visible);
        compare(field.echoMode, TextInput.Password);
        field.text = "246810";
        mouseClick(findChild(prompt, "send"));
        compare(prompt.request.calls, ["pin 246810"]);
        compare(field.text, "", "the PIN is not left in the field");
        verify(!field.visible);
        // A second press sends nothing more.
        prompt.submit();
        compare(prompt.request.calls.length, 1);
    }

    // Made on 3 and 4 December 2026, at noon UTC.
    readonly property var two: [
        { name: "alice@work.example", displayName: "Alice", createdAt: 1796385600 },
        { name: "", displayName: "", createdAt: 1796299200 }
    ]

    function test_the_person_picks_the_account_before_anything_else_is_asked() {
        var prompt = show({ accountsJson: JSON.stringify(two), pin: true });
        var list = findChild(prompt, "accounts");
        verify(list.visible);
        verify(findChild(prompt, "hint").text.indexOf("Choose") === 0);
        verify(!findChild(prompt, "field").visible, "no PIN before the choice");
        compare(prompt.request.asked, 0);
        wait(50);
        var first = findChild(list, "account0");
        compare(findChild(first, "title").text, "alice@work.example");
        compare(findChild(first, "detail").text, "Alice · Passkey made on 2026-12-04");
        var second = findChild(list, "account1");
        compare(findChild(second, "title").text, "Account without a name");
        mouseClick(second);
        mouseClick(first);
        compare(prompt.request.calls, ["choose 1"], "one choice for a request");
        verify(list.visible, "until the Agent has taken it");
        prompt.request.chosen = 1;
        verify(!list.visible);
        compare(findChild(prompt, "account").text, "Account: Account without a name");
        verify(findChild(prompt, "field").visible);
        tryVerify(function () { return prompt.request.asked === 1; }, 500, "at once");
    }

    function test_the_account_can_be_picked_with_the_keyboard() {
        var prompt = show({ accountsJson: JSON.stringify(two) });
        findChild(prompt, "accounts").forceActiveFocus();
        wait(50);
        keyClick(Qt.Key_Down);
        keyClick(Qt.Key_Return);
        compare(prompt.request.calls, ["choose 1"]);
    }

    function test_an_account_name_is_plain_text_and_stays_in_its_row() {
        var name = "<b>alice</b>" + "a".repeat(300);
        var rows = [{ name: name, displayName: "", createdAt: 0 }, two[0]];
        var prompt = show({ accountsJson: JSON.stringify(rows) });
        wait(50);
        var room = prompt.implicitHeight;
        var title = findChild(findChild(prompt, "account0"), "title");
        compare(title.textFormat, Text.PlainText);
        verify(title.contentWidth <= title.width);
        prompt.request.chosen = 0;
        var picked = findChild(prompt, "account");
        compare(picked.textFormat, Text.PlainText);
        compare(picked.text, "Account: " + name);
        wait(50);
        verify(prompt.implicitHeight <= room, "the window keeps the size it opened with");
    }

    function test_many_accounts_scroll_in_a_window_of_limited_height() {
        var many = Array(128).fill(two[0]);
        var prompt = show({ accountsJson: JSON.stringify(many) });
        wait(50);
        var list = findChild(prompt, "accounts");
        verify(list.contentHeight > list.height);
        verify(prompt.implicitHeight < 500);
    }

    function test_refusing_is_possible_before_the_choice() {
        var prompt = show({ accountsJson: JSON.stringify(two) });
        prompt.refuse();
        compare(prompt.request.calls, ["refuse"]);
    }

    function test_the_reminder_of_a_second_passkey_is_shown_and_stops_nothing() {
        verify(!findChild(show({ pin: true }), "reminder").visible);
        var prompt = show({ pin: true, secondPasskey: true });
        wait(50);
        verify(findChild(prompt, "reminder").visible);
        var text = findChild(prompt, "reminderText");
        verify(text.text.indexOf("second passkey") > 0);
        verify(text.contentWidth <= text.width && text.contentHeight <= text.parent.height);
        findChild(prompt, "field").text = "246810";
        prompt.submit();
        compare(prompt.request.calls, ["pin 246810"]);
    }

    function test_an_empty_pin_is_not_sent() {
        var prompt = show({ pin: true });
        verify(!findChild(prompt, "send").enabled);
        prompt.submit();
        compare(prompt.request.calls, []);
    }

    function test_refusing_is_possible_until_the_request_ends() {
        var phases = { waiting: true, sent: true, sending: false };
        for (var phase in phases) {
            var prompt = show({ phase: phase });
            compare(findChild(prompt, "refuse").enabled, phases[phase], phase);
            prompt.refuse();
            compare(prompt.request.calls, phases[phase] ? ["refuse"] : [], phase);
        }
    }

    function test_the_window_closes_when_nothing_waits() {
        for (var phase of ["failed", "refused"]) {
            var prompt = show({});
            var spy = createTemporaryObject(finishedSpy, test, { target: prompt });
            prompt.request.phase = "sent";
            compare(spy.count, 0);
            prompt.request.phase = phase;
            compare(spy.count, 1, phase);
        }
    }

    Component { id: other; Window { width: 100; height: 100; flags: Qt.Window; transientParent: null } }

    function test_the_window_comes_back_when_another_takes_its_place() {
        // As Chromium does with its own box, just after this window opened (#735).
        var component = Qt.createComponent("../qml/Main.qml");
        var window = createTemporaryObject(component, test, { quit: function () {} });
        tryVerify(function () { return window.active; });
        var thief = createTemporaryObject(other, test);
        for (var i = 1; i <= window.most; i++) {
            thief.visible = true;
            thief.requestActivate();
            tryCompare(window, "comebacks", i);
            tryVerify(function () { return window.visible; });
            window.requestActivate();
            tryVerify(function () { return window.active; });
        }
        // Then it leaves the place to the other one.
        thief.requestActivate();
        tryVerify(function () { return !window.active; });
        wait(400);
        compare(window.comebacks, window.most);
        verify(window.visible);
    }

    function test_the_window_stays_where_it_is_once_it_has_been_open_for_a_while() {
        var component = Qt.createComponent("../qml/Main.qml");
        var window = createTemporaryObject(component, test, { quit: function () {}, settle: 100 });
        tryVerify(function () { return window.active; });
        wait(200);
        var thief = createTemporaryObject(other, test);
        thief.visible = true;
        thief.requestActivate();
        tryVerify(function () { return !window.active; });
        wait(400);
        compare(window.comebacks, 0);
    }

    function test_a_typed_pin_survives_a_comeback() {
        var component = Qt.createComponent("../qml/Main.qml");
        var window = createTemporaryObject(component, test, { quit: function () {} });
        var prompt = findChild(window, "prompt");
        prompt.request.pin = true;
        var field = findChild(prompt, "field");
        field.text = "24";
        window.away = true;
        window.away = false;
        tryVerify(function () { return window.visible; });
        compare(field.text, "24");
        verify(field.focus);
        compare(prompt.request.calls.indexOf("refuse"), -1);
    }

    function test_the_window_opens_only_when_it_knows_the_website() {
        // The compositor keeps the size a window opens with. One that opened before the Agent had
        // answered cut off a long name in the test VM.
        var component = Qt.createComponent("../qml/Main.qml");
        var window = createTemporaryObject(component, test, { quit: function () {} });
        var prompt = findChild(window, "prompt");
        verify(window.visible);
        prompt.request.phase = "";
        verify(!window.visible);
        prompt.request.website = "bank.example." + "a".repeat(253 - 26) + ".evil.example";
        prompt.request.phase = "waiting";
        verify(window.visible);
        verify(window.height >= prompt.implicitHeight);
    }

    function test_the_window_needs_no_more_room_once_it_is_open() {
        var prompt = show({});
        // Qt lays a column out anew just before it draws, so each step waits for that.
        wait(50);
        var room = prompt.implicitHeight;
        verify(room > 100);
        for (var change of [["pin", true], ["fingerprint", true], ["phase", "sent"]]) {
            prompt.request[change[0]] = change[1];
            wait(50);
            compare(prompt.implicitHeight, room, change[0]);
        }
    }

    function test_the_real_window_loads_its_request_and_closing_it_refuses() {
        var component = Qt.createComponent("../qml/Main.qml");
        compare(component.status, Component.Ready, component.errorString());
        var quits = 0;
        var window = createTemporaryObject(component, test, { quit: function () { quits++; } });
        var prompt = findChild(window, "prompt");
        compare(prompt.request.calls[0], "load");
        compare(findChild(prompt, "website").text, "stand-in.example");
        // At once, not only after the first second.
        tryVerify(function () { return prompt.request.calls.indexOf("askMethods") > 0; }, 500);
        window.close();
        verify(window.visible, "it stays until the refusal is sent");
        compare(prompt.request.calls[prompt.request.calls.length - 1], "refuse");
        compare(quits, 0);
        prompt.request.phase = "refused";
        compare(quits, 1);
    }
}
