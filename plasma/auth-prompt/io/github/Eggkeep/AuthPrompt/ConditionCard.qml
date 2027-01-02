// One line the person should read, in a coloured card with a mark: an error or a severe condition
// (red), a warning such as Eggkeep not running (orange), information (blue) or a success
// (green). Part of the Auth Prompt (C4 component authPrompt).
import QtQuick

Rectangle {
    id: card
    property string severity: "info"
    property string text: ""
    // The height of the letters, in pixels; everything else follows it.
    property real size: 13
    readonly property real k: size / 13

    readonly property color accent: severity === "severe" ? "#ed1515"
        : severity === "warning" ? "#f67400"
        : severity === "success" ? "#27ae60"
        : "#3daee9"

    implicitWidth: 360
    implicitHeight: line.implicitHeight + 14 * k
    radius: 4 * k
    color: Qt.rgba(accent.r, accent.g, accent.b, 0.14)
    border.color: accent
    border.width: 1

    // Without these a screen reader does not find the text.
    Accessible.role: Accessible.AlertMessage
    Accessible.name: text

    Rectangle {
        id: mark
        width: 16 * card.k
        height: width
        radius: width / 2
        color: "transparent"
        border.color: card.accent
        border.width: 1.5
        anchors.left: parent.left
        anchors.leftMargin: 8 * card.k
        anchors.top: parent.top
        anchors.topMargin: 8 * card.k
        Text {
            anchors.centerIn: parent
            text: card.severity === "info" || card.severity === "success" ? "i" : "!"
            color: card.accent
            font.pixelSize: 11 * card.k
            font.bold: true
        }
    }
    Text {
        id: line
        objectName: "text"
        text: card.text
        textFormat: Text.PlainText
        color: "#fcfcfc"
        font.pixelSize: card.size
        wrapMode: Text.WordWrap
        anchors.left: mark.right
        anchors.leftMargin: 8 * card.k
        anchors.right: parent.right
        anchors.rightMargin: 8 * card.k
        anchors.verticalCenter: parent.verticalCenter
    }
}
