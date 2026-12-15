# CouldZero

Прокси-клиент для Windows. Добавьте свой SOCKS5 или HTTP-прокси, выберите правила и включите подключение одной кнопкой. Трафик перехватывается через Wintun.

## Возможности

- Профили SOCKS5 и HTTP CONNECT, в том числе с логином и паролем. Адрес можно вставить одной строкой, например `socks5://proxy.example.com:1080`.
- Правила по приложениям, доменам, IPv4-адресам, подсетям и портам. Для каждого правила можно выбрать прокси, прямое подключение или блокировку.
- Готовые наборы правил для Discord, YouTube, Telegram и других сервисов. Соединения видны во вкладке «Лог».

Туннель обрабатывает IPv4 TCP и DNS-запросы по UDP. Настройки хранятся в `%APPDATA%\CouldZero\config.json`.

## Скачать

Скачайте и распакуйте ZIP для Windows 10/11 x64. В архиве уже есть `wintun.dll`. [Релизы CouldZero](https://github.com/couldearon/CouldZero/releases/latest).

## Запуск

1. Запустите `CouldZero.exe` и подтвердите запрос прав администратора для Wintun.
2. На вкладке **Главная** добавьте свой прокси и выберите его.
3. Для выборочной маршрутизации включите **Только по правилам**. На вкладке **Правила** создайте свои правила или включите готовый набор в разделе **Лучшее**.
4. На вкладке **Главная** нажмите **Подключить**.

## Сборка из исходников

Нужны Windows 10/11 x64, Rust для `x86_64-pc-windows-msvc` и Visual Studio Build Tools с компонентом «Разработка классических приложений на C++». [Настройка Rust на Windows](https://learn.microsoft.com/en-us/windows/dev-environment/rust/setup).

Соберите проект из корневой папки репозитория.

```powershell
cargo build --release --workspace --locked
```

Положите `wintun/bin/amd64/wintun.dll` из архива Wintun рядом с `target\release\couldzero.exe`. [Скачать Wintun](https://www.wintun.net/).

## Тесты

```powershell
cargo test --workspace --locked
```

Лицензия MIT. См. [LICENSE](LICENSE).
