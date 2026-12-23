// "I forgot my PIN" (#323, ADR-0003, ADR-0027 point 5): what starting over deletes and keeps, a
// confirmation, then the Agent's Reset, for which polkit asks the account password in its own
// dialog. Afterwards the PIN section offers a new PIN. The page starts no program. It names the
// websites whose passkeys are lost, before and after a reset and when the TPM was cleared (#157).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "pin.js" as Pin
import "reset.js" as Reset

ColumnLayout {
    id: section
    required property var settings
    // The list from before the reset: afterwards the Agent has none.
    property string lost: "null"
    readonly property bool pinSet: Pin.isSet(settings.pinJson) === true
    spacing: Kirigami.Units.smallSpacing

    // The names come from websites, so they are plain text and never markup.
    QQC2.Label {
        id: cleared
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
        text: Reset.cleared(section.settings.statusJson, section.settings.websitesJson)
        visible: text !== ""
    }
    QQC2.Button {
        id: forgot
        visible: section.pinSet
        text: "I forgot my PIN"
        checkable: true
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        visible: forgot.checked && section.pinSet
        text: Reset.warning()
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
        visible: forgot.checked && section.pinSet && cleared.text === "" // one list is enough
        text: Reset.before(section.settings.websitesJson)
    }
    QQC2.CheckBox {
        id: understood
        visible: forgot.checked && section.pinSet
        text: "I understand that my PIN and the passkeys on this computer are deleted"
    }
    QQC2.Button {
        visible: forgot.checked && section.pinSet
        text: "Start over"
        enabled: understood.checked && section.settings.resetResult !== "resetting"
        onClicked: { section.lost = section.settings.websitesJson; section.settings.reset(); understood.checked = false; }
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Reset.resultText(section.settings.resetResult)
        visible: text !== ""
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        textFormat: Text.PlainText
        text: Reset.after(section.settings.resetResult, section.lost)
        visible: text !== ""
    }
}
