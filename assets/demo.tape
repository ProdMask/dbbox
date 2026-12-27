# Reproducible terminal demo script for Charm VHS (https://github.com/charmbracelet/vhs)
# Record with: vhs assets/demo.tape

Output assets/demo.gif

Require dbbox

Set Shell "bash"
Set FontSize 16
Set Width 1100
Set Height 560
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Type "# Boot a Docker-less MySQL 8.4 sandbox from a SQL dump"
Enter
Sleep 500ms

Type "dbbox up --engine mysql@8.4 --from shop.sql.gz --name shop"
Enter
Sleep 2.5s

Type "# Save an instant Copy-on-Write checkpoint"
Enter
Sleep 400ms

Type "dbbox snap save shop clean"
Enter
Sleep 1.5s

Type "# Simulate a destructive migration or accidental delete"
Enter
Sleep 400ms

Type `dbbox sql shop -e "DELETE FROM orders; SELECT COUNT(*) AS orders_left FROM orders;"`
Enter
Sleep 1.8s

Type "# Restore the clean snapshot in milliseconds"
Enter
Sleep 400ms

Type "dbbox snap restore shop clean"
Enter
Sleep 1.5s

Type `dbbox sql shop -e "SELECT COUNT(*) AS orders_restored FROM orders;"`
Enter
Sleep 1.8s

Type "dbbox down shop"
Enter
Sleep 1.5s
