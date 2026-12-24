// What the setup wizard shows and does, with settings the test controls. Run by tests/window.rs, which
// also puts stand-ins for the Agent Link on the import path, for Main.qml.
import QtQuick
import QtTest
import "../qml"
import "../qml/setup.js" as Steps

TestCase {
    id: test
    name: "Setup"
    width: 560
    height: 480
    when: windowShown
    visible: true

    readonly property string rules: '{"min":6,"max":127,"required":["digits"],"disallowed":[]}'

    Component {
        id: fakeSettings
        QtObject {
            property string pinJson: '{"set":false}'
            property string rulesJson: test.rules
            property string pinResult: ""
            property string fingersJson: "null"
            property string fingerResult: ""
            property string fingerProgress: ""
            property string faceJson: "null"
            property string faceResult: ""
            property var calls: []
            function setPin(pin) { calls.push("setPin " + pin); pinResult = "running"; }
            function enrolFinger(finger, pin) { calls.push("enrolFinger " + finger + " " + pin); fingerResult = "recording"; }
            function enrolFace(pin) { calls.push("enrolFace " + pin); faceResult = "recording"; }
            function testFace() { calls.push("testFace"); faceResult = "testing"; }
        }
    }
    Component { id: setupItem; Setup { width: 560; height: 480 } }
    Component { id: finishedSpy; SignalSpy { signalName: "finished" } }

    function show(properties, step) {
        var settings = createTemporaryObject(fakeSettings, test, properties || {});
        var setup = createTemporaryObject(setupItem, test, { settings: settings, reachable: true });
        if (step) setup.step = step;
        return setup;
    }
    function part(setup, name) { var found = findChild(setup, name); verify(found, name); return found; }
    function type(text) { for (var c of text) keyClick(c); }

    function test_the_pin_comes_first_and_only_what_works_here_is_offered() {
        compare(Steps.steps(null, null), ["welcome", "pin", "done"]);
        compare(Steps.steps([], null), ["welcome", "pin", "finger", "done"]);
        compare(Steps.steps(null, false), ["welcome", "pin", "face", "done"]);
        compare(Steps.steps(["left-thumb"], true), ["welcome", "pin", "finger", "face", "done"]);
    }

    function test_nobody_goes_past_the_pin_without_one() {
        var setup = show({});
        keyClick(Qt.Key_Return);
        compare(setup.step, "pin");
        verify(!part(setup, "next").enabled);
        setup.goOn();
        compare(setup.step, "pin");
        setup.settings.pinJson = '{"set":true}';
        verify(part(setup, "next").enabled);
        setup.goOn();
        compare(setup.step, "done");
    }

    function test_the_whole_way_works_with_the_keyboard() {
        var setup = show({ fingersJson: "[]", faceJson: '{"has":false}' });
        keyClick(Qt.Key_Return);
        type("246810"); keyClick(Qt.Key_Return);
        type("246810"); keyClick(Qt.Key_Return);
        compare(setup.settings.calls, ["setPin 246810"]);
        setup.settings.pinResult = "success"; setup.settings.pinJson = '{"set":true}';
        keyClick(Qt.Key_Return);
        compare(setup.step, "finger");
        type("246810"); keyClick(Qt.Key_Return);
        compare(setup.settings.calls[1], "enrolFinger right-index-finger 246810");
        setup.settings.fingerResult = "recorded"; setup.settings.fingersJson = '["right-index-finger"]';
        setup.goOn();
        compare(setup.step, "face");
        type("246810"); keyClick(Qt.Key_Return);
        compare(setup.settings.calls[2], "enrolFace 246810");
    }

    function test_two_different_pins_or_a_broken_rule_never_reach_the_agent() {
        for (var pins of [["246810", "246811"], ["2468", "2468"], ["abcdef", "abcdef"]]) {
            var setup = show({}, "pin");
            part(setup, "new-pin").text = pins[0];
            part(setup, "again").text = pins[1];
            verify(part(setup, "pin-said").text !== "", "it says why");
            verify(!part(setup, "set-pin").enabled);
            setup.savePin();
            compare(setup.settings.calls.length, 0);
        }
    }

    function test_the_pin_that_is_still_being_typed_is_not_called_different() {
        var setup = show({}, "pin");
        part(setup, "new-pin").text = "246810";
        compare(part(setup, "pin-said").text, "");
    }

    function test_no_field_keeps_a_pin() {
        var setup = show({ fingersJson: "[]", faceJson: '{"has":false}' }, "pin");
        part(setup, "new-pin").text = "246810"; part(setup, "again").text = "246810";
        setup.savePin();
        compare(part(setup, "new-pin").text + part(setup, "again").text, "");
        setup.settings.pinResult = "success";
        setup.step = "finger";
        part(setup, "finger-pin").text = "246810"; setup.recordFinger();
        compare(part(setup, "finger-pin").text, "");
        setup.settings.fingerResult = "recorded";
        setup.step = "face";
        part(setup, "face-pin").text = "246810"; setup.recordFace();
        compare(part(setup, "face-pin").text, "");
        for (var name of ["new-pin", "again", "finger-pin", "face-pin"])
            compare(part(setup, name).echoMode, TextInput.Password, name);
    }

    function test_a_finger_and_the_face_can_be_skipped() {
        var setup = show({ pinJson: '{"set":true}', fingersJson: "[]", faceJson: '{"has":false}' }, "finger");
        compare(part(setup, "next").text, "Skip");
        setup.goOn();
        compare(setup.step, "face");
        compare(part(setup, "next").text, "Skip");
        setup.goOn();
        compare(setup.step, "done");
        compare(part(setup, "summary").text, "Your PIN is set up.");
    }

    function test_nobody_leaves_a_step_while_something_is_recorded() {
        var setup = show({ pinJson: '{"set":true}', fingersJson: "[]", fingerResult: "recording", fingerProgress: '{"step":"lift","done":2,"needed":5}' }, "finger");
        verify(!part(setup, "next").enabled);
        verify(!part(setup, "later").enabled);
        setup.goOn();
        compare(setup.step, "finger");
        compare(part(setup, "finger-said").text, "Lift your finger and touch again (2 of 5 done).");
        setup.settings.fingerResult = "failure: duplicate";
        verify(part(setup, "next").enabled);
        compare(part(setup, "finger-said").text, "That finger is already recorded, for you or for someone else.");
    }

    function test_a_wrong_pin_and_a_face_that_does_not_match_are_told_apart() {
        var setup = show({ pinJson: '{"set":true}', faceJson: '{"has":true}' }, "face");
        part(setup, "face-pin").text = "999999"; setup.recordFace();
        setup.settings.faceResult = "failure: not-recognised";
        compare(part(setup, "face-said").text, "The PIN is not right. No face was recorded.");
        part(setup, "test-face").clicked();
        setup.settings.faceResult = "failure: not-recognised";
        compare(part(setup, "face-said").text, "Not recognised.");
    }

    function test_the_end_says_what_is_set_up() {
        var both = show({ pinJson: '{"set":true}', fingersJson: '["left-thumb"]', faceJson: '{"has":true}' }, "done");
        compare(part(both, "summary").text, "Your PIN, a finger and your face are set up.");
        var spy = createTemporaryObject(finishedSpy, test, { target: both });
        part(both, "next").clicked();
        compare(spy.count, 1);
    }

    function test_without_the_agent_it_says_so_and_goes_nowhere() {
        var setup = show({});
        setup.reachable = false;
        verify(part(setup, "not-running").visible);
        verify(!part(setup, "next").enabled);
        verify(part(setup, "later").enabled);
    }

    // The real window, with the stand-ins for the Agent Link: `mode` is what the Agent answers.
    function open(file, mode) {
        var component = Qt.createComponent("../qml/" + file);
        compare(component.status, Component.Ready, component.errorString());
        var ends = [];
        var window = component.createObject(null, { patience: 300, quit: function () { ends.push("quit"); }, leave: function () { ends.push("leave"); } });
        var link = window.data.filter(function (o) { return o.standIn === "link"; })[0];
        var settings = window.data.filter(function (o) { return o.standIn === "settings"; })[0];
        settings.answer = mode;
        return { window: window, link: link, ends: ends };
    }

    function test_a_first_run_opens_only_for_a_person_without_a_pin() {
        var none = open("FirstRun.qml", '{"set":false}');
        verify(!none.window.visible);
        none.link.reachable = true;
        verify(none.window.visible);
        wait(400);
        compare(none.ends, [], "it does not run out of patience once it is open");
        var set = open("FirstRun.qml", '{"set":true}');
        set.link.reachable = true;
        verify(!set.window.visible);
        compare(set.ends, ["leave"]);
        none.window.destroy(); set.window.destroy();
    }

    function test_a_first_run_without_the_agent_ends_and_shows_nothing() {
        var run = open("FirstRun.qml", "null");
        tryCompare(run.ends, "length", 1);
        compare(run.ends, ["leave"]);
        verify(!run.window.visible);
        run.window.destroy();
    }

    Component { id: other; Window { width: 100; height: 100; flags: Qt.Window; transientParent: null } }

    function test_the_window_takes_the_keyboard_back_from_the_starting_desktop() {
        var run = open("FirstRun.qml", '{"set":false}');
        run.link.reachable = true;
        tryVerify(function () { return run.window.active; });
        var desktop = createTemporaryObject(other, test);
        desktop.visible = true;
        desktop.requestActivate();
        tryCompare(run.window, "comebacks", 1);
        tryVerify(function () { return run.window.visible; });
        compare(run.ends, [], "hiding for a moment ends nothing");
        run.window.destroy();
    }

    function test_opened_by_hand_it_always_shows() {
        var run = open("Main.qml", '{"set":true}');
        verify(run.window.visible);
        run.link.reachable = true;
        verify(run.window.visible);
        compare(run.ends, []);
        run.window.destroy();
    }
}
