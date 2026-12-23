#pragma once

#include "benchmark/ResultSummary.h"

#include <QWidget>

class QLabel;

class ResultsTab : public QWidget {
    Q_OBJECT

public:
    explicit ResultsTab(QWidget* parent = nullptr);
    void setMessage(const QString& message);
    void setSummary(const ResultSummary& summary);

private:
    QLabel* m_headline = nullptr;
    QLabel* m_advice = nullptr;
    QLabel* m_details = nullptr;
};
