package sandbox_test

import (
	"fmt"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func ExampleValidateEngineSpec() {
	spec, err := sandbox.ValidateEngineSpec("mysql@8.4")
	if err != nil {
		panic(err)
	}
	fmt.Println(spec.Family, spec.Version, spec.String())
	// Output:
	// mysql 8.4 mysql@8.4
}

func ExampleValidateName() {
	fmt.Println(sandbox.ValidateName("shop-dev") == nil)
	fmt.Println(sandbox.ValidateName("../escape") == nil)
	// Output:
	// true
	// false
}
