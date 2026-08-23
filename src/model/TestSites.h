#pragma once

#include <QString>
#include <QStringList>

namespace TestSites {

QString normalize(const QString& input, QString* error = nullptr);
QStringList parse(const QString& text);
QString serialize(const QStringList& sites);

}
