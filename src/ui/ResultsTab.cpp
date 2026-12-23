#include "ui/ResultsTab.h"

#include <QFrame>
#include <QLabel>
#include <QScrollArea>
#include <QVBoxLayout>

ResultsTab::ResultsTab(QWidget* parent)
    : QWidget(parent)
{
    auto* content = new QWidget(this);
    auto* layout = new QVBoxLayout(content);
    const auto addLabel = [content, layout](const char* name) {
        auto* label = new QLabel(content);
        label->setObjectName(QLatin1String(name));
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        layout->addWidget(label);
        return label;
    };
    m_headline = addLabel("resultHeadline");
    QFont font = m_headline->font();
    font.setPointSizeF(font.pointSizeF() + 2);
    font.setBold(true);
    m_headline->setFont(font);
    m_advice = addLabel("resultAdvice");
    m_details = addLabel("resultDetails");
    layout->addStretch();

    // The details can be taller than the panel, above all in a small window.
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidget(content);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(scroll);

    setMessage(QStringLiteral("Which DNS resolver is fastest for you?"));
    m_advice->setText(QStringLiteral("Tick the resolvers to test and press Start. The answer appears here; you can stop at any time and still see results."));
    m_advice->show();
}

void ResultsTab::setMessage(const QString& message)
{
    setSummary({message, {}, {}});
}

void ResultsTab::setSummary(const ResultSummary& summary)
{
    m_headline->setText(summary.headline);
    m_advice->setText(summary.advice);
    m_advice->setVisible(!summary.advice.isEmpty());
    m_details->setText(summary.details.join(QLatin1Char('\n')));
    m_details->setVisible(!summary.details.isEmpty());
}
