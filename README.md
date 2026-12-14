# svod-plugin-rbac

Проверка разрешений на действие в области конкретного ресурса.

`RbacPlugin` регистрирует управление ролями, группами и назначениями на `/rbac`. `authorize` проверяет прямые и групповые назначения. Для запуска нужны PostgreSQL, сеанс пользователя и модель ролей.

## Сборка

Rust stable, редакция 2024, PostgreSQL. Рядом с каталогом этого крейта разместите репозитории организации [svod-platform](https://github.com/svod-platform): `svod-kernel` (0.4, ветка `migrate/jiff-diesel-2.4`).

```sh
cargo test --locked
```

Подключение в продукте из соседнего каталога:

```toml
svod-plugin-rbac = { version = "0.1", path = "../svod-plugin-rbac" }
```
