# Terminal demo for VHS (https://github.com/charmbracelet/vhs)
# Record with: vhs assets/demo.tape
# Run "dbbox engine install mysql@8.4" first, so that the demo doesn't wait for the download.

Output assets/demo.gif

Require dbbox

Set Shell "bash"
Set FontSize 16
Set Width 1100
Set Height 560
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

# A small dump to load.
Hide
Type `printf "CREATE TABLE orders (id int AUTO_INCREMENT PRIMARY KEY, total int);\nINSERT INTO orders (total) VALUES (10), (20), (30);\n" | gzip > shop.sql.gz`
Enter
Type "clear"
Enter
Show

Type "# Start MySQL 8.4 with a dump in it"
Enter
Type "dbbox up --engine mysql@8.4 --name shop --from shop.sql.gz"
Enter
Wait+Screen /Started sandbox shop/
Sleep 1.5s

Type "# Save the data"
Enter
Type "dbbox snap save shop clean"
Enter
Wait+Screen /Saved snapshot/
Sleep 1s

Type `dbbox sql shop -e "DELETE FROM orders; SELECT COUNT(*) AS orders_left FROM orders;"`
Enter
Wait+Screen /orders_left/
Sleep 1.5s

Type "# Go back to the saved data"
Enter
Type "dbbox snap restore shop clean"
Enter
Wait+Screen /Restored snapshot/
Type `dbbox sql shop -e "SELECT COUNT(*) AS orders_restored FROM orders;"`
Enter
Wait+Screen /orders_restored/
Sleep 1.5s

Type "dbbox down shop"
Enter
Wait+Screen /Stopped sandbox/
Sleep 1.5s
