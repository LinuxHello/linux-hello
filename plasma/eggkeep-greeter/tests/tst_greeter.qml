// What the Eggkeep Greeter shows and does in each state of login board D, with a fake greetd
// (demo/FakeGreetd.qml). Run with tests/run.sh (qmltestrunner, Qt 6).
import QtQuick
import QtTest
import "../qml"
import "../demo"
import "../demo/states.js" as States
import "../qml/greeter.js" as G

TestCase {
    id: test
    name: "Greeter"
    width: 1024
    height: 640
    when: windowShown
    // Shown, so that `visible` of an item inside says whether the person would see it.
    visible: true

    Component { id: fakeGreetd; FakeGreetd {} }
    Component { id: greeterScreen; Greeter { quitWhenStarted: false; pictureFolder: ""; wallpaper: ""; stillMoving: 50 } }

    // The view of state `index` of the board, as the screen builds it.
    function view(index) {
        var s = JSON.parse(JSON.stringify(States.STATES[index]));
        s.reachable = s.reachable !== false;
        s.desktop = States.DESKTOPS[s.desktop || 0];
        return s;
    }

    function cardTexts(index) {
        return G.cards(view(index)).map(function (c) { return c.severity + ": " + c.text; });
    }

    // A screen on a fake greetd in state `index`.
    function screenIn(index) {
        var fake = createTemporaryObject(fakeGreetd, test, { state: States.STATES[index] });
        var screen = createTemporaryObject(greeterScreen, test, { greetd: fake });
        return screen;
    }

    function test_the_question_is_shown_above_the_field() {
        compare(cardTexts(0), []);
        compare(G.ring(view(0)), "busy");
        verify(G.asking(view(0)));
        compare(G.placeholder(view(0)), "PIN");
        var screen = screenIn(0);
        verify(!findChild(screen, "question").visible, "the pictures and the field say it");
        verify(!findChild(screenIn(6), "question").visible, "the field says Password");
        compare(G.prompt({ phase: "asking", question: "New password:" }), "New password:", "another question of PAM is shown");
        compare(G.prompt({ phase: "asking", question: "Account password (or touch the fingerprint sensor and press Enter): " }), "Your PIN is locked. Type your account password.");
        verify(findChild(screen, "field").visible);
    }

    // What the screen of listenedTo announced.
    property var told: []

    // The screen of screenIn, which writes down what it announces instead of announcing it.
    function listenedTo(index) {
        var screen = screenIn(index);
        told = [];
        screen.tell = function (text) { told = told.concat([text]); };
        return screen;
    }

    function test_a_screen_reader_gets_the_name_the_question_and_the_messages() {
        var screen = screenIn(3);
        compare(findChild(screen, "name").Accessible.role, Accessible.StaticText);
        compare(findChild(screen, "name").Accessible.name, "Alex");
        compare(findChild(screen, "card-0").Accessible.role, Accessible.AlertMessage);
        compare(findChild(screen, "card-0").Accessible.name, "Wrong PIN.");
        screen.greetd.question = "New password:";
        compare(findChild(screen, "question").Accessible.role, Accessible.StaticText);
        compare(findChild(screen, "question").Accessible.name, "New password:");
    }

    // P-107: any user may choose their own full name, and everybody sees it before signing in.
    function test_a_persons_name_is_never_read_as_markup() {
        var name = "<b>x</b><img src='/var/tmp/x.png' width='900' height='600'>";
        var alone = screenIn(0);
        alone.greetd.peopleJson = JSON.stringify([{ account: "mallory", name: name }]);
        compare(findChild(alone, "name").text, name);
        compare(findChild(alone, "name").textFormat, Text.PlainText);
        var several = screenIn(0);
        several.greetd.peopleJson = JSON.stringify([{ account: "mallory", name: name }, { account: "anna", name: "Anna" }]);
        var button = findChild(several, "person-mallory");
        compare(button.contentItem.text, name);
        compare(button.contentItem.textFormat, Text.PlainText);
    }

    function test_each_new_message_is_announced_once() {
        var screen = listenedTo(0);
        screen.greetd.state = States.STATES[3];
        compare(told, ["Wrong PIN."]);
        screen.present = true;
        screen.attemptJson = JSON.stringify({ available: ["pin"] });
        compare(told, ["Wrong PIN."], "another change of the view says nothing again");
        findChild(screen, "field").text = "1234";
        compare(told, ["Wrong PIN."], "nothing that is typed is announced");
        screen.reachable = false;
        compare(told.length, 2, "only the new one of two cards");
        verify(told[1] !== "Wrong PIN.");
    }

    function test_the_same_message_is_announced_again_after_it_was_gone() {
        var screen = listenedTo(3);
        screen.greetd.state = States.STATES[0];
        screen.greetd.state = States.STATES[3];
        compare(told, ["Wrong PIN."]);
    }

    function test_an_info_line_is_a_blue_card_and_hides_the_field() {
        compare(cardTexts(1), ["info: Touch the fingerprint sensor or look at the camera."]);
        compare(G.ring(view(1)), "busy");
        verify(!G.asking(view(1)));
        verify(!findChild(screenIn(1), "field").visible);
    }

    function test_success_says_which_desktop_starts() {
        compare(cardTexts(2), ["success: Starting Plasma (Wayland)…"]);
        compare(G.ring(view(2)), "success");
    }

    function test_an_error_line_stays_a_red_card_with_the_question() {
        compare(cardTexts(3), ["severe: Wrong PIN."]);
        compare(cardTexts(4), ["severe: Not recognised."]);
        compare(cardTexts(5), ["severe: Too many wrong PINs. Your PIN is locked for 12 minutes. Use your account password."]);
        for (var i = 3; i <= 5; i++) {
            compare(G.ring(view(i)), "error");
            verify(G.asking(view(i)));
        }
    }

    function test_eggkeep_not_running_warns_and_asks_the_password() {
        compare(cardTexts(6), ["warning: " + G.UNAVAILABLE]);
        compare(G.ring(view(6)), "off");
        compare(G.placeholder(view(6)), "Password");
    }

    function test_a_condition_before_sign_in_is_shown_with_the_question() {
        compare(G.cards(view(7))[0].severity, "severe");
        verify(G.asking(view(7)));
    }

    function test_a_line_after_sign_in_shows_with_the_other_desktop() {
        compare(cardTexts(8), [
            "info: Your PIN expires in 5 days. Change it with eggkeep-ctl pin change.",
            "success: Starting GNOME…"
        ]);
    }

    function test_the_greeter_adds_no_words_to_a_refusal_with_its_own_line() {
        compare(G.cards({ phase: "refused", lines: [{ kind: "error", text: "Wrong PIN." }] }).length, 1);
        compare(G.cards({ phase: "refused", lines: [] }), [{ severity: "severe", text: "Not signed in." }]);
    }

    function test_after_a_refused_answer_the_next_attempt_starts_at_once() {
        compare(G.next("refused", true), "again");
        var screen = screenIn(0);
        screen.begin();
        findChild(screen, "field").text = "1234";
        screen.submit();
        screen.greetd.state = { phase: "refused", lines: [{ kind: "error", text: "Wrong PIN." }] };
        compare(screen.greetd.calls, ["begin alex", "answer 1234", "begin alex"]);
    }

    function test_a_refusal_without_an_answer_waits_for_the_person() {
        compare(G.next("refused", false), "wait");
        var screen = screenIn(0);
        screen.begin();
        screen.greetd.state = { phase: "refused", lines: [{ kind: "error", text: "Locked." }] };
        compare(screen.greetd.calls, ["begin alex"]);
        verify(findChild(screen, "go").visible);
        compare(findChild(screen, "go").text, "Try again");
        screen.submit();
        compare(screen.greetd.calls, ["begin alex", "begin alex"]);
    }

    // PAM went on to the password because the Agent was not there (it restarted).
    function eggkeepLeft(screen) {
        screen.greetd.state = {
            phase: "asking",
            question: "Password: ",
            lines: [{ kind: "info", text: G.MODULE_UNAVAILABLE }]
        };
    }

    function test_eggkeep_gone_from_an_attempt_starts_one_new_attempt() {
        var screen = screenIn(0);
        screen.begin();
        eggkeepLeft(screen);
        tryVerify(function () { return screen.greetd.calls.length === 3; }, 4000);
        compare(screen.greetd.calls, ["begin alex", "cancel", "begin alex"]);
        // It stays away: the second attempt also goes to the password, and no third one starts.
        screen.greetd.state = { phase: "waiting", lines: [] };
        eggkeepLeft(screen);
        wait(2600);
        compare(screen.greetd.calls, ["begin alex", "cancel", "begin alex"]);
    }

    function test_eggkeep_asking_again_allows_the_next_retry() {
        var screen = screenIn(0);
        screen.begin();
        eggkeepLeft(screen);
        tryVerify(function () { return screen.greetd.calls.length === 3; }, 4000);
        screen.greetd.state = { phase: "asking", question: "PIN: ", lines: [] };
        eggkeepLeft(screen);
        tryVerify(function () { return screen.greetd.calls.length === 5; }, 4000);
    }

    function test_a_password_being_typed_is_not_thrown_away() {
        var screen = screenIn(0);
        screen.begin();
        findChild(screen, "field").text = "hunter";
        eggkeepLeft(screen);
        wait(2600);
        compare(screen.greetd.calls, ["begin alex"]);
    }

    // A screen whose face check is over after 100 ms, asking Eggkeep's question `question`.
    function askingWithFace(question) {
        var fake = createTemporaryObject(fakeGreetd, test, {
            state: { phase: "asking", question: question, lines: [] }
        });
        return createTemporaryObject(greeterScreen, test, { greetd: fake, faceWindow: 100 });
    }

    function test_look_again_is_offered_once_the_face_check_is_over() {
        var screen = askingWithFace("PIN (or use the fingerprint sensor or the camera, then press Enter): ");
        screen.begin();
        verify(!findChild(screen, "lookAgain").visible);
        tryVerify(function () { return findChild(screen, "lookAgain").visible; }, 2000);
    }

    function test_look_again_starts_a_new_attempt() {
        var screen = askingWithFace("PIN (or look at the camera and press Enter): ");
        screen.begin();
        tryVerify(function () { return findChild(screen, "lookAgain").visible; }, 2000);
        // Visible is not yet in its place: the column moves its items before the next picture, and on a busy computer
        // the click came first and missed.
        verify(waitForItemPolished(findChild(screen, "lookAgain").parent));
        mouseClick(findChild(screen, "lookAgain"));
        compare(screen.greetd.calls, ["begin alex", "cancel", "begin alex"]);
        // The new attempt has its own face check, so the button goes until that one is over.
        verify(!findChild(screen, "lookAgain").visible);
    }

    function test_look_again_is_not_offered_without_the_camera_or_while_typing() {
        var screen = askingWithFace("PIN (or touch the fingerprint sensor and press Enter): ");
        screen.begin();
        wait(300);
        verify(!findChild(screen, "lookAgain").visible);
        var typing = askingWithFace("PIN (or look at the camera and press Enter): ");
        typing.begin();
        findChild(typing, "field").text = "12";
        wait(300);
        verify(!findChild(typing, "lookAgain").visible);
    }

    // The tones of the three pictures, in their order.
    function tones(s) {
        return G.pictures(s).map(function (p) { return p.method + ":" + p.tone; }).join(" ");
    }
    // What the Agent says when `method` recognised the person.
    function matched(method) {
        var o = {}; o[method] = "matched";
        return JSON.stringify({ available: ["pin", "fingerprint", "face"], active: [], result: "success", outcomes: o });
    }

    function test_a_method_that_cannot_be_used_is_grey() {
        compare(tones({ phase: "asking", question: States.QUESTION, attempt: { available: ["pin", "fingerprint", "face"] } }),
                "pin:ready fingerprint:ready face:ready");
        var restarted = view(9);
        compare(tones(restarted), "pin:ready fingerprint:off face:off");
        compare(G.pictures(restarted)[1].detail, "After your PIN");
        var screen = screenIn(9);
        screen.attemptJson = JSON.stringify(States.STATES[9].attempt);
        verify(findChild(screen, "methods").visible);
        verify(!findChild(screen, "question").visible, "the pictures and the field say it");
    }

    function test_the_pictures_follow_the_question_where_the_agent_says_nothing() {
        compare(tones({ phase: "asking", question: States.QUESTION, attempt: {} }), "pin:ready fingerprint:ready face:ready");
        compare(tones({ phase: "asking", question: "PIN (or touch the fingerprint sensor and press Enter):" }), "pin:ready fingerprint:ready face:off");
        compare(tones({ phase: "asking", question: "Account password (or touch the fingerprint sensor and press Enter): " }), "pin:off fingerprint:ready face:off");
        compare(tones({ phase: "asking", question: "Password:" }), "pin:off fingerprint:off face:off");
    }

    function test_while_nothing_is_known_no_method_is_called_unavailable() {
        compare(tones(view(1)), "pin:ready fingerprint:ready face:ready");
        compare(G.pictures(view(1))[1].detail, "");
    }

    function test_how_a_method_ended_is_shown_on_its_picture() {
        compare(tones({ phase: "asking", question: States.QUESTION,
                        attempt: { available: ["pin", "fingerprint", "face"], outcomes: { pin: "wrong-pin", fingerprint: "matched", face: "unavailable" } } }),
                "pin:failed fingerprint:done face:off");
    }

    function test_a_recognised_finger_signs_in_without_enter() {
        var screen = screenIn(0);
        screen.begin();
        screen.attemptJson = matched("fingerprint");
        compare(screen.greetd.calls, ["begin alex", "answer "]);
        // Once only, whatever the Agent says next.
        screen.attemptJson = JSON.stringify({ available: ["pin"], result: "success", outcomes: { fingerprint: "matched" } });
        compare(screen.greetd.calls.length, 2);
    }

    function test_a_finger_before_the_question_signs_in_when_it_comes() {
        var fake = createTemporaryObject(fakeGreetd, test, { state: { phase: "waiting" } });
        var screen = createTemporaryObject(greeterScreen, test, { greetd: fake });
        screen.attemptJson = matched("fingerprint");
        compare(fake.calls, []);
        fake.state = States.STATES[0];
        compare(fake.calls, ["answer "]);
    }

    function test_a_face_counts_only_after_a_sign_of_the_person() {
        var screen = screenIn(0);
        screen.begin();
        screen.attemptJson = matched("face");
        compare(screen.greetd.calls, ["begin alex"]);
        compare(G.cards(screen.view)[0].text, G.FACE_SEEN);
        findChild(screen, "field").forceActiveFocus();
        keyClick(Qt.Key_Shift);
        compare(screen.greetd.calls, ["begin alex", "answer "]);
    }

    function test_a_movement_of_the_mouse_is_a_sign_but_not_just_after_the_opening() {
        var screen = screenIn(0);
        screen.begin();
        screen.attemptJson = matched("face");
        mouseMove(screen, 30, 300);
        mouseMove(screen, 40, 310);
        verify(!screen.present);
        tryCompare(screen, "movementCounts", true);
        mouseMove(screen, 60, 330);
        compare(screen.greetd.calls, ["begin alex", "answer "]);
    }

    function test_a_match_that_is_not_enough_sends_nothing() {
        var screen = screenIn(0);
        screen.begin();
        screen.attemptJson = JSON.stringify({ available: ["pin", "fingerprint"], result: "", outcomes: { fingerprint: "matched" } });
        compare(screen.greetd.calls, ["begin alex"]);
    }

    function test_the_button_asks_for_the_password_and_warns() {
        var screen = screenIn(0);
        screen.begin();
        var button = findChild(screen, "password");
        verify(button.visible);
        compare(button.text, "Sign in with password");
        button.clicked();
        compare(screen.greetd.calls, ["begin alex", "answer password"]);
        screen.greetd.state = { phase: "asking", question: "Password:", lines: [] };
        compare(G.cards(screen.view)[0], { severity: "warning", text: G.PASSWORD_WARNING });
        compare(tones(screen.view), "pin:off fingerprint:off face:off");
        verify(button.visible);
        button.clicked();
        verify(!screen.password);
        compare(screen.greetd.calls, ["begin alex", "answer password", "cancel", "begin alex"]);
    }

    function test_after_a_wrong_password_the_password_is_asked_for_again() {
        var screen = screenIn(0);
        screen.begin();
        screen.usePassword();
        screen.greetd.state = { phase: "waiting" };
        screen.greetd.state = { phase: "refused", lines: [] };
        screen.greetd.state = { phase: "waiting" };
        screen.greetd.state = States.STATES[0];
        compare(screen.greetd.calls, ["begin alex", "answer password", "begin alex", "answer password"]);
    }

    function test_typing_the_word_does_the_same_as_the_button() {
        var screen = screenIn(0);
        findChild(screen, "field").text = " Password ";
        screen.submit();
        verify(screen.password);
    }

    function test_the_button_is_not_there_where_the_password_is_asked_anyway() {
        verify(!findChild(screenIn(6), "password").visible);
        verify(!G.offerPassword({ phase: "asking", question: "Password:" }));
    }

    function test_the_persons_own_picture_takes_the_place_of_the_letter() {
        var screen = screenIn(0);
        compare(findChild(screen, "picture").status, Image.Null);
        screen.pictureFolder = Qt.resolvedUrl("pictures/");
        tryCompare(findChild(screen, "picture"), "status", Image.Ready);
        // Really drawn, and not only read: the middle has the picture's colour, and the corner beside the circle has not.
        var photo = findChild(screen, "photo");
        function colour(x, y) { var at = photo.mapToItem(screen, x, y); return grabImage(screen).pixel(Math.round(at.x), Math.round(at.y)); }
        tryVerify(function () { return Qt.colorEqual(colour(36, 36), "#27ae60"); });
        verify(!Qt.colorEqual(colour(1, 1), "#27ae60"));
        // Away and back, as when another person is chosen in between.
        screen.pictureFolder = "";
        tryVerify(function () { return !Qt.colorEqual(colour(36, 30), "#27ae60"); });
        screen.pictureFolder = Qt.resolvedUrl("pictures/");
        tryVerify(function () { return Qt.colorEqual(colour(36, 36), "#27ae60"); });
    }

    // The contrast of two colours as the Web Content Accessibility Guidelines measure it.
    function contrast(a, b) {
        function light(c) {
            var v = [c.r, c.g, c.b].map(function (x) { return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); });
            return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
        }
        var x = light(a) + 0.05, y = light(b) + 0.05;
        return Math.max(x, y) / Math.min(x, y);
    }

    // 4.5 for text, 3 for pictures, borders and the ground of a field (WCAG 2.1, AA).
    function test_everything_can_be_told_apart_from_its_ground() {
        var c = screenIn(0).colours;
        for (var text of ["text", "quiet", "off", "failed", "done"]) verify(contrast(c[text], c.panel) >= 4.5, text);
        verify(contrast(c.fieldText, c.field) >= 4.5);
        verify(contrast(c.fieldHint, c.field) >= 4.5);
        verify(contrast(c.text, c.act) >= 4.5, "white on the blue button");
        for (var other of ["field", "ready", "line", "focus"]) verify(contrast(c[other], c.panel) >= 3, other);
    }

    function test_no_text_is_smaller_than_16_at_a_usual_height_and_all_grows_with_the_screen() {
        var screen = screenIn(0);
        screen.width = 1920;
        screen.height = 1200;
        verify(screen.u > 1.6);
        var small = [];
        (function look(item) {
            if (item.visible && item.text && item.font && item.font.pixelSize < 16 * screen.u - 0.5) small.push(item.text + " " + item.font.pixelSize);
            for (var i = 0; i < item.children.length; i++) look(item.children[i]);
        })(screen);
        compare(small, []);
        verify(findChild(screen, "field").height >= 44 * screen.u);
        verify(findChild(screen, "password").height >= 44 * screen.u);
    }

    function test_the_corners_can_be_read_on_a_white_wallpaper() {
        var screen = screenIn(0);
        screen.wallpaper = Qt.resolvedUrl("pictures/white");
        tryCompare(findChild(screen, "wallpaper"), "visible", true);
        waitForRendering(screen);
        var motto = findChild(screen, "motto"), image = grabImage(screen);
        var at = motto.mapToItem(screen, motto.width + 12, motto.height / 2);
        verify(contrast(screen.colours.quiet, image.pixel(Math.round(at.x), Math.round(at.y))) >= 4.5);
        at = findChild(screen, "today").mapToItem(screen, -12, findChild(screen, "today").height / 2);
        verify(contrast(screen.colours.quiet, image.pixel(Math.round(at.x), Math.round(at.y))) >= 4.5);
    }

    function test_the_logo_and_its_line_are_there() {
        var screen = screenIn(0);
        tryCompare(findChild(screen, "logo"), "status", Image.Ready);
        compare(findChild(screen, "motto").text, "Your secret never leaves the nest.");
    }

    function test_nothing_covers_anything_on_a_small_screen() {
        for (var state = 0; state < States.STATES.length; state++) {
            var screen = screenIn(state);
            screen.width = 1280;
            screen.height = 720;
            screen.attemptJson = JSON.stringify(States.STATES[state].attempt || {});
            waitForRendering(screen);
            var panel = findChild(screen, "panel");
            verify(panel.y >= 0 && panel.y + panel.height <= 720, States.STATES[state].name + ": " + panel.y + " " + panel.height);
            var brand = findChild(screen, "brand");
            verify(brand.x + brand.width <= panel.x || brand.y + brand.height <= panel.y, "the logo beside " + States.STATES[state].name);
        }
    }

    function test_a_wallpaper_is_shown_and_a_broken_one_is_not() {
        var screen = screenIn(0);
        var back = findChild(screen, "wallpaper");
        verify(!back.visible);
        screen.wallpaper = Qt.resolvedUrl("pictures/alex");
        tryCompare(back, "visible", true);
        screen.wallpaper = Qt.resolvedUrl("tst_greeter.qml");
        tryCompare(back, "visible", false);
        verify(findChild(screen, "field").visible);
    }

    // A stand-in for the Power object of the Agent Link; it records what the screen asks for.
    Component {
        id: fakePower
        QtObject {
            property bool canRestart: true
            property bool canShutDown: true
            property bool failed: false
            property var calls: []
            function restart() { calls = calls.concat(["restart"]); }
            function shutDown() { calls = calls.concat(["shutDown"]); }
        }
    }

    // A screen in state `index` with that stand-in.
    function screenWithPower(index) {
        var screen = screenIn(index);
        screen.power = createTemporaryObject(fakePower, test);
        waitForRendering(screen); // so that the buttons are where the clicks go
        return screen;
    }

    function test_power_buttons_are_there_only_when_they_work() {
        var screen = screenIn(0);
        verify(!findChild(screen, "restart").visible && !findChild(screen, "shutDown").visible, "nobody to ask");
        screen = screenWithPower(0);
        verify(findChild(screen, "restart").visible && findChild(screen, "shutDown").visible);
        screen.power.canRestart = false;
        verify(!findChild(screen, "restart").visible && findChild(screen, "shutDown").visible);
        screen.power.canShutDown = false;
        verify(!findChild(screen, "shutDown").visible);
    }

    function test_one_press_restarts_nothing() {
        [["restart", "Restart", "Press again to restart"], ["shutDown", "Shut down", "Press again to shut down"]].forEach(function (b) {
            var screen = screenWithPower(0);
            var button = findChild(screen, b[0]);
            compare(button.text, b[1]);
            mouseClick(button);
            compare(screen.power.calls, []);
            compare(button.text, "Press again");
            compare(button.Accessible.name, b[2]);
            mouseClick(button);
            compare(screen.power.calls, [b[0]]);
            compare(button.text, b[1]);
        });
    }

    function test_the_question_goes_away() {
        var screen = screenWithPower(0);
        var restart = findChild(screen, "restart"), shutDown = findChild(screen, "shutDown");
        screen.powerWait = 50;
        mouseClick(restart);
        tryCompare(restart, "text", "Restart");
        screen.powerWait = 5000;
        mouseClick(restart);
        mouseClick(shutDown);
        compare(restart.text, "Restart");
        mouseClick(restart);
        compare(screen.power.calls, [], "each was pressed once since the other");
    }

    function test_a_refused_restart_is_said() {
        var screen = screenWithPower(0);
        verify(G.cards(screen.view).length === 0);
        screen.power.failed = true;
        compare(G.cards(screen.view), [{ severity: "severe", text: "The computer could not be restarted or shut down." }]);
    }

    function test_no_power_buttons_once_signed_in() {
        var screen = screenWithPower(0);
        mouseClick(findChild(screen, "restart"));
        screen.greetd.state = { phase: "signed-in", lines: [] };
        verify(!findChild(screen, "restart").visible && !findChild(screen, "shutDown").visible);
    }

    function test_enter_in_the_field_restarts_nothing() {
        var screen = screenWithPower(0);
        mouseClick(findChild(screen, "restart"));
        findChild(screen, "field").forceActiveFocus();
        keyClick(Qt.Key_Return);
        compare(screen.power.calls, []);
        compare(screen.greetd.calls, ["answer "]);
    }

    function test_the_buttons_fit() {
        function overlap(a, b, screen) {
            var p = a.mapToItem(screen, 0, 0), q = b.mapToItem(screen, 0, 0);
            return p.x < q.x + b.width && q.x < p.x + a.width && p.y < q.y + b.height && q.y < p.y + a.height;
        }
        [[1024, 640], [1280, 720], [1920, 1080]].forEach(function (size) {
            for (var state = 0; state < States.STATES.length; state++) {
                var screen = screenWithPower(state);
                screen.width = size[0];
                screen.height = size[1];
                screen.attemptJson = JSON.stringify(States.STATES[state].attempt || {});
                screen.keyboard = createTemporaryObject(fakeKeyboard, test, { capsLock: true, lamp: true, // one card more
                    layoutsJson: '["US (dvorak-alt-intl)","DK","DE (nodeadkeys)"]', options: "grp:alt_shift_toggle" });
                waitForRendering(screen);
                var restart = findChild(screen, "restart"), shutDown = findChild(screen, "shutDown");
                if (!restart.visible) continue;
                var where = " " + size[0] + " " + States.STATES[state].name;
                screen.pressPower("shutDown");
                verify(shutDown.contentItem.implicitWidth <= shutDown.width, "the longest text" + where);
                verify(!overlap(restart, shutDown, screen), "each other" + where);
                [restart, shutDown].forEach(function (b) {
                    ["panel", "desktops", "password"].forEach(function (name) {
                        var other = findChild(screen, name);
                        verify(!other.visible || !overlap(b, other, screen), name + where);
                    });
                });
                var layout = findChild(screen, "layout");
                verify(layout.visible === G.asking(screen.view), "the layout" + where);
                ["panel", "password", "brand"].forEach(function (name) {
                    var other = findChild(screen, name);
                    verify(!layout.visible || !other.visible || !overlap(layout, other, screen), "the layout and " + name + where);
                });
            }
        });
    }

    // A stand-in for the Keyboard object of the Agent Link: `lamp` is the lamp, which the screen sees when it looks.
    Component {
        id: fakeKeyboard
        QtObject {
            property bool capsLock: false
            property bool lamp: false
            property string layoutsJson: ""
            property string options: ""
            function look() { capsLock = lamp; }
        }
    }

    // A screen in state `index` with that stand-in and its lamp lit.
    function screenWithCapsLock(index) {
        var screen = screenIn(index);
        screen.lampWait = 20;
        screen.keyboard = createTemporaryObject(fakeKeyboard, test, { lamp: true });
        return screen;
    }

    readonly property var capsCard: ({ severity: "warning", text: "Caps Lock is on." })

    // Whether the screen says that Caps Lock is on.
    function saysCapsLock(screen) {
        return G.cards(screen.view).some(function (c) { return c.text === capsCard.text; });
    }

    function test_caps_lock_is_said_while_a_hidden_answer_is_asked() {
        var pin = screenWithCapsLock(0);
        tryVerify(function () { return saysCapsLock(pin); });
        compare(G.cards(pin.view), [capsCard]);
        var password = screenWithCapsLock(6);
        tryVerify(function () { return saysCapsLock(password); });
        compare(G.cards(password.view).pop(), capsCard, "beside the field, below the other cards");
    }

    function test_caps_lock_is_not_said_otherwise() {
        verify(!saysCapsLock(screenIn(0)), "nobody to ask");
        var screen = screenWithCapsLock(0);
        tryVerify(function () { return saysCapsLock(screen); });
        screen.greetd.secret = false;
        verify(!saysCapsLock(screen), "the letters can be seen");
        screen.greetd.secret = true;
        verify(saysCapsLock(screen));
        ["waiting", "refused", "signed-in", "started"].forEach(function (phase) {
            screen.greetd.state = { phase: phase, lines: [] };
            verify(!saysCapsLock(screen), phase);
        });
    }

    function test_caps_lock_is_looked_at_again_and_again() {
        var screen = screenWithCapsLock(0);
        screen.keyboard.lamp = false;
        wait(100);
        verify(!saysCapsLock(screen));
        screen.keyboard.lamp = true;
        tryVerify(function () { return saysCapsLock(screen); });
        screen.keyboard.lamp = false;
        tryVerify(function () { return !saysCapsLock(screen); });
    }

    // A screen in state `index` with a keyboard that may have these layouts and has these options.
    function layoutSaid(index, layouts, options) {
        var screen = screenIn(index);
        screen.keyboard = createTemporaryObject(fakeKeyboard, test, { layoutsJson: layouts, options: options });
        var box = findChild(screen, "layout");
        return box.visible ? [findChild(box, "layoutName").text, findChild(box, "layoutKeys").visible ? findChild(box, "layoutKeys").text : ""] : [];
    }

    function test_the_layout_in_use_is_said() {
        compare(layoutSaid(0, '["DK"]', ""), ["Keyboard: DK", ""]);
        compare(layoutSaid(0, '["DK"]', "compose:ralt,grp:alt_shift_toggle"), ["Keyboard: DK", "Alt+Shift changes it."]);
        compare(layoutSaid(6, '["US (intl)"]', "grp:win_space_toggle"), ["Keyboard: US (intl)", "Super+Space changes it."]);
        compare(layoutSaid(0, '["DK"]', "grp:an_option_we_do_not_know"), ["Keyboard: DK", ""]);
        compare(layoutSaid(1, '["DK"]', ""), [], "nothing is typed");
        compare(layoutSaid(2, '["DK"]', ""), [], "signed in");
    }

    function test_an_unknown_layout_is_not_guessed() {
        compare(layoutSaid(0, '["DK","DE"]', "grp:alt_shift_toggle"), ["Keyboard: DK or DE", "Alt+Shift changes it."]);
        compare(layoutSaid(0, '[]', ""), []);
        compare(layoutSaid(0, "", ""), []);
        verify(!findChild(screenIn(0), "layout").visible, "nobody to ask");
    }

    function test_signed_in_starts_the_chosen_desktop() {
        var screen = screenIn(0);
        screen.desktop = 1;
        screen.greetd.state = { phase: "signed-in", lines: [] };
        tryVerify(function () { return screen.greetd.calls.indexOf("start 1") >= 0; }, 3000);
    }

    function test_the_answer_is_sent_and_the_field_emptied() {
        var screen = screenIn(0);
        var field = findChild(screen, "field");
        field.text = "246810";
        screen.submit();
        compare(screen.greetd.calls, ["answer 246810"]);
        compare(field.text, "");
    }
}
