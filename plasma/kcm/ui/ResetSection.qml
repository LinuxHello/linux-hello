// "I forgot my PIN" (#323, ADR-0003, ADR-0027 point 5): what starting over deletes and keeps, a
// confirmation, then the Agent's Reset, for which polkit asks the account password in its own
// dialog. Afterwards the PIN section offers a new PIN. The page starts no program.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "reset.js" as Reset

ColumnLayout {
    id: section
    required property var settings
    spacing: Kirigami.Units.smallSpacing

    QQC2.Button {
        id: forgot
        text: "I forgot my PIN"
        checkable: true
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        visible: forgot.checked
        text: Reset.warning()
    }
    QQC2.CheckBox {
        id: understood
        visible: forgot.checked
        text: "I understand that my PIN and the passkeys on this computer are deleted"
    }
    QQC2.Button {
        visible: forgot.checked
        text: "Start over"
        enabled: understood.checked && section.settings.resetResult !== "resetting"
        onClicked: { section.settings.reset(); understood.checked = false; }
    }
    QQC2.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Reset.resultText(section.settings.resetResult)
        visible: text !== ""
    }
}
