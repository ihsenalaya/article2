// Offline Go text/template syntax and bytes check. Does not execute K3s.
package main
import (
    "bytes"
    "crypto/sha256"
    "fmt"
    "os"
    "text/template"
)
func main(){
    buf,err:=os.ReadFile("config-v3.toml.tmpl.review")
    if err!=nil {panic(err)}
    t,err:=template.New("config-v3.toml.tmpl").Option("missingkey=error").Parse(string(buf))
    if err!=nil {panic(err)}
    var actual bytes.Buffer
    if err=t.Execute(&actual,nil); err!=nil {panic(err)}
    if !bytes.Equal(actual.Bytes(),buf) {panic("unexpected dynamic content")}
    fmt.Printf("Go template bytes %d SHA256 %x\n",actual.Len(),sha256.Sum256(actual.Bytes()))
}
