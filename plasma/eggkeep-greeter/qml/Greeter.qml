// The Eggkeep Greeter's screen: the person's picture and name, PAM's question above the field,
// pictures of the ways to sign in, PAM's info and error lines as coloured cards, the button for the account
// password, the desktop menu and the clock (login board D of
// the UI proposals; ADR-0028, amendment of 2026-11-22). Part of the greeter (C4 component greeter).
//
// `greetd` is the Greetd object of the Agent Link plugin, or any object with the same properties
// and calls (the demo and the tests use a plain QtObject). The screen starts no program: greetd
// starts the desktop after the window closes (ADR-0026).
import QtQuick
import QtQuick.Controls.Basic
import io.github.Eggkeep.AuthPrompt
import "greeter.js" as G

Rectangle {
    id: screen
    objectName: "greeter"

    // The link to greetd: phase, question, secret, linesJson, desktopsJson, peopleJson; load(),
    // begin(account), answer(text), start(index), cancel().
    required property var greetd
    // Whether the Eggkeep Agent answered Ping.
    property bool reachable: true
    // The Power object of the Agent Link: canRestart, canShutDown, failed; restart(), shutDown(). null without it.
    property var power: null
    // Which of its buttons was pressed once and asks to be pressed again ("restart", "shutDown" or ""), and for how many
    // milliseconds it asks; the tests shorten it.
    property string powerAsked: ""
    property int powerWait: 5000
    // The Keyboard object of the Agent Link: capsLock, layoutsJson, options; look(). null without it. And how often the
    // screen looks, in milliseconds; the tests shorten it.
    property var keyboard: null
    property int lampWait: 200
    // What the Agent says about the sign-in that runs, as AgentLink's stateJson gives it; empty when it says nothing.
    property string attemptJson: ""
    // Where the pictures that people chose for themselves are: Ubuntu's service for accounts keeps them there, one file
    // per account, readable by everybody. KDE's page Users sets them.
    property string pictureFolder: "file:///var/lib/AccountsService/icons/"
    // The wallpaper that an administrator chose on the page "Login page" (ADR-0039); without one the plain colour stays.
    property url wallpaper: "file:///var/lib/eggkeep-login-screen/wallpaper"
    // The time shown at the top right; the demo fixes it.
    property string clock: Qt.formatTime(new Date(), "hh:mm")
    // Whether the window may close itself once greetd agreed to start the desktop.
    property bool quitWhenStarted: true

    // Which person and desktop are chosen, and whether the person answered in this attempt.
    property int person: 0
    property int desktop: 0
    property bool answered: false
    // Whether a new attempt was started because Eggkeep was not there (G.retry); cleared once
    // Eggkeep asks for a PIN again.
    property bool retried: false
    // Whether the face check of the running attempt is over (G.offerLookAgain), and after how many
    // milliseconds it is; the tests shorten it.
    property bool faceOver: false
    // Whether the person chose the account password (the button at the bottom left).
    property bool password: false
    // Whether the word for it was sent in this attempt, so that it is sent once only.
    property bool passwordSaid: false
    // Whether the empty answer was sent for a finger or a face in this attempt, so that it is sent once only.
    property bool entered: false
    // Whether somebody touched the computer since the login screen opened (G.enterByItself), and for how many
    // milliseconds a movement of the mouse does not count; the tests shorten it.
    property bool present: false
    property int stillMoving: G.STILL_MOVING_MS
    property bool movementCounts: false
    property int faceWindow: G.FACE_WINDOW_MS

    readonly property var people: JSON.parse(greetd.peopleJson || "[]")
    readonly property var desktops: JSON.parse(greetd.desktopsJson || "[]")
    readonly property var view: ({
        phase: greetd.phase,
        question: greetd.question,
        secret: greetd.secret,
        lines: JSON.parse(greetd.linesJson || "[]"),
        reachable: reachable,
        desktop: desktops[desktop] || "",
        attempt: JSON.parse(attemptJson || "{}"),
        password: password,
        present: present,
        powerFailed: power !== null && power.failed,
        capsLock: keyboard !== null && keyboard.capsLock
    })

    // The messages, and those that were announced already: the cards are made anew at every change of the view, so a card
    // that appears does not say whether its message is new.
    readonly property var cards: G.cards(view)
    property var announced: []
    onCardsChanged: {
        var texts = cards.map(function (c) { return c.text; });
        G.newTexts(announced, texts).forEach(function (text) { screen.tell(text); });
        announced = texts;
    }
    // Has a screen reader say a message at once. Qt before 6.8 (Ubuntu 24.04) cannot; there the message can only be read.
    property var tell: function (text) {
        if (screen.Accessible.announce) screen.Accessible.announce(text, Accessible.Assertive);
    }

    color: colours.ground
    width: 1024
    height: 640

    Image {
        id: back
        objectName: "wallpaper"
        anchors.fill: parent
        source: screen.wallpaper
        // Not larger than the screen, however large the picture is.
        sourceSize.width: screen.width
        sourceSize.height: screen.height
        fillMode: Image.PreserveAspectCrop
        asynchronous: true
        visible: status === Image.Ready
        // Darker, so that white text can be read on any picture.
        Rectangle { anchors.fill: parent; color: screen.colours.ground; opacity: 0.45 }
    }

    // Every size on this screen is a multiple of this one, so that the text is as easy to read on a laptop with many small
    // pixels as on a large monitor: cage, unlike a desktop, does not enlarge anything.
    property real u: Math.max(0.8, Math.min(width / 1100, height / 720))
    // The date under the clock; the demo fixes it.
    property string today: Qt.formatDate(new Date(), "dddd d MMMM")

    // The colours, in one place; tests/tst_greeter.qml measures whether they can be told apart. They are fixed, because
    // nobody has signed in yet whose colour scheme could be asked.
    readonly property QtObject colours: QtObject {
        readonly property color ground: "#1d2433"
        readonly property color panel: "#121824"      // behind everything in the middle
        readonly property color text: "#fcfcfc"
        readonly property color quiet: "#c8cdd2"      // the second line of something
        readonly property color off: "#98a2b0"        // a method that cannot be used now
        readonly property color ready: "#f8982a"
        readonly property color done: "#3ccf7e"
        readonly property color failed: "#ff7b72"
        readonly property color field: "#fcfcfc"      // white, so that nobody has to look for it
        readonly property color fieldText: "#1d2433"
        readonly property color fieldHint: "#5a6472"
        readonly property color act: "#1b6fb5"        // the ground of white text
        readonly property color line: "#8a94a3"       // the border of a button
        readonly property color focus: "#8fc3da"
    }

    // A button beside the main thing: a border says that it is one, and a thicker one that the keyboard is there.
    component Quiet: Button {
        id: quiet
        font.pixelSize: 16 * screen.u
        leftPadding: 18 * screen.u
        rightPadding: leftPadding
        implicitHeight: 44 * screen.u
        contentItem: Text { text: quiet.text; textFormat: Text.PlainText; font: quiet.font; color: screen.colours.text; verticalAlignment: Text.AlignVCenter; horizontalAlignment: Text.AlignHCenter }
        background: Rectangle {
            radius: 6 * screen.u
            color: quiet.down ? "#3a465a" : quiet.hovered ? "#2c3647" : screen.colours.panel
            border { width: quiet.visualFocus ? 3 : 1; color: quiet.visualFocus ? screen.colours.focus : screen.colours.line }
        }
    }

    // Starts a sign-in for the chosen person.
    function begin() {
        answered = false;
        entered = false;
        passwordSaid = false;
        faceOver = false;
        faceTimer.restart();
        if (people.length > 0) greetd.begin(people[person].account);
    }

    // Chooses another person: the running sign-in ends and the new one starts.
    function choose(index) {
        if (index === person) return;
        person = index;
        password = false;
        field.text = "";
        greetd.cancel();
        begin();
    }

    function submit() {
        if (greetd.phase === "asking") {
            // The word can still be typed; then the screen shows the same as after the button.
            if (G.eggkeepAsks(view) && G.isPasswordWord(field.text)) { usePassword(); return; }
            answered = true;
            greetd.answer(field.text);
            field.text = "";
        } else if (greetd.phase === "refused" || greetd.phase === "idle") {
            begin();
        }
    }

    // Signs in with the account password: Eggkeep's question gets the word that asks for it.
    function usePassword() {
        field.text = "";
        password = true; // onViewChanged then sends the word
    }
    function sayPassword() {
        if (password && !passwordSaid && G.eggkeepAsks(view)) {
            passwordSaid = true;
            answered = true;
            greetd.answer(G.PASSWORD_WORD);
        }
    }
    // And back: a new attempt, in which every method runs again.
    function useEggkeep() {
        password = false;
        field.text = "";
        greetd.cancel();
        begin();
    }

    // Presses Enter for the person when a finger or a face was recognised (G.enterByItself).
    function enterIfRecognised() {
        if (entered || !G.enterByItself(view, present)) return;
        entered = true;
        answered = true;
        field.text = "";
        greetd.answer("");
    }
    onViewChanged: { sayPassword(); enterIfRecognised(); }

    // A press of a power button. The first one only asks, because the login screen is also shown while somebody else is
    // still signed in, and a restart ends their programs.
    function pressPower(which) {
        if (powerAsked !== which) {
            powerAsked = which;
            powerTimer.restart();
            return;
        }
        powerAsked = "";
        if (which === "restart") power.restart();
        else power.shutDown();
    }
    Timer {
        id: powerTimer
        interval: screen.powerWait
        onTriggered: screen.powerAsked = ""
    }

    // Looks at the lamps of the keyboard while an answer is typed. Nothing tells the screen when they change.
    Timer {
        interval: screen.lampWait
        running: screen.keyboard !== null && G.asking(screen.view)
        repeat: true
        triggeredOnStart: true
        onTriggered: screen.keyboard.look()
    }

    Timer {
        interval: screen.stillMoving
        running: true
        onTriggered: screen.movementCounts = true
    }
    // Below everything else, so the buttons keep their clicks. A click on them counts through what they do.
    MouseArea {
        anchors.fill: parent
        hoverEnabled: true
        onPositionChanged: if (screen.movementCounts) screen.present = true
        onPressed: { screen.present = true; field.forceActiveFocus(); }
    }

    // Starts a new attempt, so that the camera looks again.
    function lookAgain() {
        present = true;
        greetd.cancel();
        begin();
    }

    Timer {
        id: faceTimer
        interval: screen.faceWindow
        onTriggered: screen.faceOver = true
    }

    // Starts one new attempt when Eggkeep was not there for this one (G.retry).
    function retryIfEggkeepLeft() {
        if (G.eggkeepAsks(view)) retried = false;
        if (G.retry(view, answered, field.text !== "", retried)) {
            retried = true;
            retrySoon.restart();
        }
    }

    // A short wait, so that an Agent that is restarting has taken its bus name again.
    Timer {
        id: retrySoon
        interval: 2000
        onTriggered: {
            if (screen.answered || field.text !== "") return;
            screen.greetd.cancel();
            screen.begin();
        }
    }

    Connections {
        target: screen.greetd
        function onLinesJsonChanged() { screen.retryIfEggkeepLeft(); }
        function onPhaseChanged() {
            screen.retryIfEggkeepLeft();
            var step = G.next(screen.greetd.phase, screen.answered);
            if (step === "again") screen.begin();
            else if (step === "start") startSoon.restart();
            else if (step === "quit" && screen.quitWhenStarted) Qt.quit();
            if (screen.greetd.phase === "asking") field.forceActiveFocus();
        }
    }

    // A moment to read "Starting …" and a line PAM sent after the sign-in, then greetd starts the
    // desktop.
    Timer {
        id: startSoon
        interval: 1200
        onTriggered: screen.greetd.start(screen.desktop)
    }

    // Darker towards the top, so that the logo's line and the clock can be read on a light wallpaper too.
    Rectangle {
        objectName: "top"
        visible: back.visible
        anchors { left: parent.left; right: parent.right; top: parent.top }
        height: 190 * screen.u
        gradient: Gradient {
            GradientStop { position: 0; color: Qt.alpha(screen.colours.ground, 0.9) }
            GradientStop { position: 0.55; color: Qt.alpha(screen.colours.ground, 0.7) }
            GradientStop { position: 1; color: Qt.alpha(screen.colours.ground, 0) }
        }
    }

    // Whose screen this is. The tile, because it is the one drawing of the logo that may stand on any picture (brand guide).
    Row {
        objectName: "brand"
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.margins: 24 * screen.u
        spacing: 14 * screen.u
        Image {
            objectName: "logo"
            source: "eggkeep.svg"
            width: 56 * screen.u; height: width
            sourceSize.width: 256
            sourceSize.height: 256
            Accessible.role: Accessible.Graphic
            Accessible.name: "The Eggkeep logo, a waving penguin with an egg on its feet"
        }
        Column {
            anchors.verticalCenter: parent.verticalCenter
            Text { text: "Eggkeep"; color: screen.colours.text; font.pixelSize: 24 * screen.u; font.bold: true }
            Text { objectName: "motto"; text: "Your secret never leaves the nest."; color: screen.colours.quiet; font.pixelSize: 16 * screen.u }
        }
    }

    Column {
        anchors.top: parent.top
        anchors.right: parent.right
        anchors.margins: 24 * screen.u
        Text { objectName: "clock"; text: screen.clock; color: screen.colours.text; font.pixelSize: 28 * screen.u; anchors.right: parent.right }
        Text { objectName: "today"; text: screen.today; color: screen.colours.quiet; font.pixelSize: 16 * screen.u; anchors.right: parent.right }
    }
    Timer {
        interval: 10000
        running: true
        repeat: true
        onTriggered: { screen.clock = Qt.formatTime(new Date(), "hh:mm"); screen.today = Qt.formatDate(new Date(), "dddd d MMMM"); }
    }

    // One dark ground under everything in the middle, so that it can be read on every wallpaper and is seen as one thing.
    Rectangle {
        objectName: "panel"
        anchors.centerIn: middle
        width: middle.width + 72 * screen.u
        height: middle.height + 56 * screen.u
        radius: 16 * screen.u
        color: screen.colours.panel
        opacity: 0.86
        border { width: 1; color: "#3a465a" }
    }

    Column {
        id: middle
        width: Math.min(parent.width - 112 * screen.u, 480 * screen.u)
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.verticalCenter: parent.verticalCenter
        spacing: 16 * screen.u

        // The people, when there is more than one, with their names: a letter alone says too little.
        Row {
            visible: screen.people.length > 1
            spacing: 10 * screen.u
            anchors.horizontalCenter: parent.horizontalCenter
            Repeater {
                model: screen.people
                delegate: Quiet {
                    id: who
                    required property var modelData
                    required property int index
                    readonly property bool chosen: index === screen.person
                    objectName: "person-" + modelData.account
                    text: modelData.name
                    implicitHeight: 40 * screen.u
                    font.bold: chosen
                    onClicked: screen.choose(index)
                    Accessible.checked: chosen
                    background: Rectangle {
                        radius: height / 2
                        color: who.chosen ? screen.colours.act : who.hovered ? "#2c3647" : "transparent"
                        border { width: who.visualFocus ? 3 : 1; color: who.visualFocus ? screen.colours.focus : who.chosen ? screen.colours.act : screen.colours.line }
                    }
                }
            }
        }

        // The picture with the ring.
        Item {
            width: 116 * screen.u; height: width
            anchors.horizontalCenter: parent.horizontalCenter
            Canvas {
                id: ring
                objectName: "ring"
                property string tone: G.ring(screen.view)
                anchors.fill: parent
                onToneChanged: requestPaint()
                onWidthChanged: requestPaint()
                onPaint: {
                    var c = getContext("2d");
                    c.reset();
                    c.lineWidth = 4 * screen.u;
                    c.strokeStyle = tone === "success" ? screen.colours.done : tone === "error" ? screen.colours.failed
                        : tone === "off" ? screen.colours.off : screen.colours.focus;
                    c.setLineDash(tone === "busy" ? [4, 4] : []);
                    c.beginPath();
                    c.arc(width / 2, height / 2, width / 2 - 3 * screen.u, 0, 2 * Math.PI);
                    c.stroke();
                }
            }
            Rectangle {
                id: face
                width: 92 * screen.u; height: width; radius: width / 2
                anchors.centerIn: parent
                color: screen.colours.act
                Text {
                    anchors.centerIn: parent
                    text: G.initial(screen.people.length ? screen.people[screen.person].name : "")
                    textFormat: Text.PlainText
                    color: screen.colours.text; font.pixelSize: 40 * screen.u; font.bold: true
                    visible: !photo.there
                }
            }
            // The person's own picture, cut to a circle. Without one the first letter stays.
            Image {
                id: file
                objectName: "picture"
                visible: false
                source: screen.people.length && screen.pictureFolder ? screen.pictureFolder + screen.people[screen.person].account : ""
                sourceSize.width: 256
                sourceSize.height: 256
                fillMode: Image.PreserveAspectCrop
                onStatusChanged: photo.load()
            }
            // Always visible, and empty without a picture: a canvas that is not shown neither loads nor paints. It loads
            // the picture itself, and not while it paints, because then it never hears that it was loaded.
            Canvas {
                id: photo
                objectName: "photo"
                property bool there: false
                width: face.width; height: width
                anchors.centerIn: parent
                function load() {
                    if (file.status === Image.Ready && available) loadImage(file.source);
                    there = file.status === Image.Ready && isImageLoaded(file.source);
                    requestPaint();
                }
                onAvailableChanged: load()
                onImageLoaded: load()
                onWidthChanged: requestPaint()
                onPaint: {
                    var c = getContext("2d");
                    c.reset();
                    if (!there) return;
                    c.beginPath(); c.arc(width / 2, width / 2, width / 2, 0, 2 * Math.PI); c.clip();
                    var scale = width / Math.min(file.implicitWidth, file.implicitHeight);
                    var w = file.implicitWidth * scale, h = file.implicitHeight * scale;
                    c.drawImage(file.source, (width - w) / 2, (width - h) / 2, w, h);
                }
            }
        }
        Text {
            objectName: "name"
            Accessible.role: Accessible.StaticText
            Accessible.name: text
            // With several people the chosen button above says it.
            visible: screen.people.length <= 1
            text: screen.people.length ? screen.people[screen.person].name : "No account to sign in to"
            // A person chooses their own full name, and everybody sees it: never markup (P-107).
            textFormat: Text.PlainText
            color: screen.colours.text; font.pixelSize: 26 * screen.u; font.bold: true
            width: parent.width
            elide: Text.ElideRight
            horizontalAlignment: Text.AlignHCenter
        }

        // The three ways to sign in, grey where one cannot be used now.
        Row {
            objectName: "methods"
            visible: screen.reachable && !G.signedIn(screen.view)
            anchors.horizontalCenter: parent.horizontalCenter
            Repeater {
                model: G.pictures(screen.view)
                delegate: Column {
                    id: way
                    required property var modelData
                    readonly property bool off: modelData.tone === "off"
                    objectName: "method-" + modelData.method
                    width: 156 * screen.u
                    spacing: 4 * screen.u
                    Accessible.role: Accessible.StaticText
                    Accessible.name: modelData.title + ": " + modelData.detail
                    MethodPicture {
                        objectName: "picture-" + way.modelData.method
                        kind: way.modelData.method
                        ink: way.modelData.tone === "done" ? screen.colours.done : way.modelData.tone === "failed" ? screen.colours.failed
                            : way.off ? screen.colours.off : screen.colours.ready
                        width: 64 * screen.u; height: width
                        opacity: way.off ? 0.6 : 1
                        anchors.horizontalCenter: parent.horizontalCenter
                    }
                    Text {
                        text: way.modelData.title
                        textFormat: Text.PlainText
                        color: way.off ? screen.colours.off : screen.colours.text; font.pixelSize: 18 * screen.u; font.bold: !way.off
                        anchors.horizontalCenter: parent.horizontalCenter
                    }
                    Text {
                        text: way.modelData.detail
                        textFormat: Text.PlainText
                        color: way.modelData.tone === "failed" ? screen.colours.failed : way.off ? screen.colours.off : screen.colours.quiet
                        font.pixelSize: 16 * screen.u
                        width: parent.width
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                    }
                }
            }
        }

        Repeater {
            objectName: "cards"
            model: screen.cards
            delegate: ConditionCard {
                required property var modelData
                required property int index
                objectName: "card-" + index
                severity: modelData.severity
                text: modelData.text
                size: 16 * screen.u
                // As wide as its text, up to the column's width.
                width: Math.min(measure.advanceWidth + 4 * size, middle.width)
                anchors.horizontalCenter: parent.horizontalCenter
                TextMetrics { id: measure; font.pixelSize: 16 * screen.u; text: modelData.text }
            }
        }

        Text {
            objectName: "question"
            Accessible.role: Accessible.StaticText
            Accessible.name: text
            visible: text !== "" && G.asking(screen.view)
            text: G.prompt(screen.view)
            textFormat: Text.PlainText
            color: screen.colours.text; font.pixelSize: 18 * screen.u
            width: parent.width
            wrapMode: Text.WordWrap
            horizontalAlignment: Text.AlignHCenter
        }
        Row {
            topPadding: 6 * screen.u
            spacing: 8 * screen.u
            visible: G.asking(screen.view) || screen.greetd.phase === "refused"
            anchors.horizontalCenter: parent.horizontalCenter
            TextField {
                id: field
                objectName: "field"
                visible: G.asking(screen.view)
                width: 340 * screen.u
                height: 50 * screen.u
                leftPadding: 16 * screen.u
                font.pixelSize: 20 * screen.u
                echoMode: screen.greetd.secret ? TextInput.Password : TextInput.Normal
                placeholderText: G.placeholder(screen.view)
                placeholderTextColor: screen.colours.fieldHint
                color: screen.colours.fieldText
                selectionColor: screen.colours.act
                background: Rectangle { color: screen.colours.field; radius: 6 * screen.u; border { width: field.activeFocus ? 3 : 1; color: field.activeFocus ? screen.colours.focus : screen.colours.line } }
                onAccepted: screen.submit()
                Keys.priority: Keys.BeforeItem
                Keys.onPressed: function (event) { screen.present = true; event.accepted = false; }
            }
            Quiet {
                id: go
                objectName: "go"
                text: screen.greetd.phase === "refused" ? "Try again" : "→"
                Accessible.name: screen.greetd.phase === "refused" ? "Try again" : "Sign in"
                onClicked: screen.submit()
                height: 50 * screen.u
                width: screen.greetd.phase === "refused" ? implicitWidth : height
                leftPadding: screen.greetd.phase === "refused" ? 18 * screen.u : 0
                font.pixelSize: (screen.greetd.phase === "refused" ? 18 : 30) * screen.u
                font.bold: true
                background: Rectangle {
                    radius: 6 * screen.u
                    color: go.down ? "#155a94" : screen.colours.act
                    border { width: go.visualFocus ? 3 : 0; color: screen.colours.focus }
                }
            }
        }
        Quiet {
            objectName: "lookAgain"
            text: "Look at the camera again"
            visible: G.offerLookAgain(screen.view, screen.faceOver, field.text !== "")
            anchors.horizontalCenter: parent.horizontalCenter
            onClicked: screen.lookAgain()
        }
    }

    // Which keyboard layout is in use and which keys change it, above the button for the password: a hidden answer does
    // not show that its letters are other ones. It takes the space beside the panel and breaks its lines there.
    Rectangle {
        id: layout
        objectName: "layout"
        readonly property var names: JSON.parse((screen.keyboard && screen.keyboard.layoutsJson) || "[]")
        visible: names.length > 0 && G.asking(screen.view)
        anchors.left: parent.left
        anchors.bottom: passwordButton.top
        anchors.leftMargin: 24 * screen.u
        anchors.bottomMargin: 10 * screen.u
        width: Math.max(layoutName.width, layoutKeys.visible ? layoutKeys.width : 0) + 24 * screen.u
        height: layoutLines.height + 16 * screen.u
        radius: 6 * screen.u
        color: screen.colours.panel
        // Up to the panel in the middle, less the margins and its own edges.
        readonly property real room: (screen.width - middle.width - 72 * screen.u) / 2 - (24 + 24 + 12) * screen.u
        Column {
            id: layoutLines
            anchors.centerIn: parent
            Text {
                id: layoutName
                objectName: "layoutName"
                text: G.layoutName(layout.names)
                textFormat: Text.PlainText
                color: screen.colours.text
                font.pixelSize: 16 * screen.u
                width: Math.min(implicitWidth, layout.room)
                wrapMode: Text.WordWrap
            }
            Text {
                id: layoutKeys
                objectName: "layoutKeys"
                text: G.layoutKeys(screen.keyboard ? screen.keyboard.options : "")
                textFormat: Text.PlainText
                visible: text !== ""
                color: screen.colours.quiet
                font.pixelSize: 16 * screen.u
                width: Math.min(implicitWidth, layout.room)
                wrapMode: Text.WordWrap
            }
        }
    }

    Quiet {
        id: passwordButton
        objectName: "password"
        text: screen.password ? "Sign in with Eggkeep instead" : "Sign in with password"
        visible: (screen.password && screen.reachable && !G.signedIn(screen.view)) || G.offerPassword(screen.view)
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        anchors.margins: 24 * screen.u
        onClicked: screen.password ? screen.useEggkeep() : screen.usePassword()
    }

    // Restart and shut down, above the desktop menu: the panel in the middle can reach far down, so the space beside it is
    // the one that is always free. Gone once somebody is signed in, so that nobody stops a desktop that starts.
    Row {
        objectName: "power"
        visible: !G.signedIn(screen.view)
        spacing: 8 * screen.u
        anchors.right: parent.right
        anchors.bottom: desktopMenu.visible ? desktopMenu.top : parent.bottom
        anchors.rightMargin: 24 * screen.u
        anchors.bottomMargin: (desktopMenu.visible ? 10 : 24) * screen.u
        component PowerButton: Quiet {
            required property string label
            property bool asks: screen.powerAsked === objectName
            text: asks ? "Press again" : label
            Accessible.name: asks ? "Press again to " + label.toLowerCase() : label
            width: 132 * screen.u
            leftPadding: 8 * screen.u
            font.bold: asks
            onClicked: screen.pressPower(objectName)
        }
        PowerButton { objectName: "restart"; label: "Restart"; visible: screen.power !== null && screen.power.canRestart }
        PowerButton { objectName: "shutDown"; label: "Shut down"; visible: screen.power !== null && screen.power.canShutDown }
    }

    ComboBox {
        id: desktopMenu
        objectName: "desktops"
        model: screen.desktops
        currentIndex: screen.desktop
        onActivated: function (index) { screen.desktop = index; }
        // With one desktop there is nothing to choose.
        visible: screen.desktops.length > 1
        displayText: "Desktop: " + currentText
        width: 290 * screen.u
        height: 44 * screen.u
        font.pixelSize: 16 * screen.u
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: 24 * screen.u
        leftPadding: 16 * screen.u
        contentItem: Text { text: desktopMenu.displayText; textFormat: Text.PlainText; font: desktopMenu.font; color: screen.colours.text; verticalAlignment: Text.AlignVCenter; elide: Text.ElideRight }
        background: Rectangle {
            radius: 6 * screen.u
            color: screen.colours.panel
            border { width: desktopMenu.visualFocus ? 3 : 1; color: desktopMenu.visualFocus ? screen.colours.focus : screen.colours.line }
        }
        palette.window: screen.colours.panel
        palette.text: screen.colours.text
        palette.base: screen.colours.panel
        palette.dark: screen.colours.text
        palette.highlight: screen.colours.act
        palette.highlightedText: screen.colours.text
        palette.buttonText: screen.colours.text
    }
}
