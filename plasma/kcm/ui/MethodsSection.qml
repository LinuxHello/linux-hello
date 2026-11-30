// Where each method works (#456): a row per context and a switch per method. A row the
// administrator manages shows a padlock and cannot be changed. A change writes only the person's
// own layer; the Agent refuses what the defaults or the administrator do not allow, and the page
// then shows the Agent's error.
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
                    enabled: !line.modelData.managed
                    onToggled: {
                        var text = Methods.toggled(section.settings.userPolicy, section.settings.policyJson, line.modelData.context, modelData, checked);
                        if (text !== "") section.settings.setUserPolicyText(text);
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
}
