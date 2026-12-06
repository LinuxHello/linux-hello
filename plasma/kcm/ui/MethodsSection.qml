// Where each method works (#456): a row per context and a switch per method. A row the
// administrator manages shows a padlock and cannot be changed. A change writes only the person's
// own layer, and only after the person's PIN (ADR-0018, amendment of 2026-12-06; #491): a toggled
// switch waits for the PIN, and Cancel puts the switches back. The Agent refuses what the defaults
// or the administrator do not allow, and the page says how the save ended.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import "methods.js" as Methods

ColumnLayout {
    id: section
    required property var settings
    readonly property var names: ({ login: "Logging in", unlock: "Unlocking the screen", sudo: "sudo", session: "Passkeys in apps" })
    readonly property int labelWidth: Kirigami.Units.gridUnit * 10
    readonly property int cellWidth: Kirigami.Units.gridUnit * 6
    // The layer a toggled switch would write, waiting for the PIN; empty when nothing waits.
    property string pendingText: ""
    readonly property bool locked: section.pendingText !== "" || section.settings.policyResult === "saving"

    RowLayout {
        QQC2.Label { text: ""; Layout.preferredWidth: section.labelWidth }
        Repeater {
            model: ["PIN", "Fingerprint", "Face"]
            delegate: QQC2.Label { required property string modelData; text: modelData; Layout.preferredWidth: section.cellWidth }
        }
    }
    Repeater {
        model: Methods.table(section.settings.policyJson)
        delegate: RowLayout {
            id: line
            required property var modelData
            QQC2.Label { text: section.names[line.modelData.context] || line.modelData.context; Layout.preferredWidth: section.labelWidth }
            Repeater {
                model: ["pin", "fingerprint", "face"]
                delegate: QQC2.Switch {
                    required property string modelData
                    Layout.preferredWidth: section.cellWidth
                    checked: line.modelData.methods[modelData]
                    enabled: !line.modelData.managed && !section.locked
                    onToggled: {
                        var text = Methods.toggled(section.settings.userPolicy, section.settings.policyJson, line.modelData.context, modelData, checked);
                        if (text !== "") section.pendingText = text;
                    }
                }
            }
            Kirigami.Icon {
                source: "object-locked"
                visible: line.modelData.managed
                implicitWidth: Kirigami.Units.iconSizes.small
                implicitHeight: implicitWidth
                QQC2.ToolTip.visible: hover.hovered
                QQC2.ToolTip.text: "Your administrator decides this."
                HoverHandler { id: hover }
            }
        }
    }
    RowLayout {
        visible: section.pendingText !== ""
        QQC2.Label { text: "Type your PIN to save this change." }
        Kirigami.PasswordField {
            id: pin
            placeholderText: ""
        }
        QQC2.Button {
            text: "Save"
            enabled: pin.text !== ""
            onClicked: {
                section.settings.setUserPolicyText(section.pendingText, pin.text);
                pin.text = "";
                section.pendingText = "";
            }
        }
        QQC2.Button {
            text: "Cancel"
            onClicked: {
                pin.text = "";
                section.pendingText = "";
                section.settings.refresh();
            }
        }
    }
    QQC2.Label {
        objectName: "policy-result"
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        text: Methods.saveResultText(section.settings.policyResult)
    }
}
