;; SPDX-License-Identifier: Apache-2.0
(component
  (core module $m
    (memory (export "memory") 1 1)
    (func (export "alloc") (param i32 i32 i32 i32) (result i32)
      (i32.const 16))
    (func (export "classify") (param $ptr i32) (param $n i32) (result i32)
      (local $j i32) (local $v i32)
      (block $done
        (loop $loop
          (br_if $done (i32.ge_u (local.get $j) (local.get $n)))
          (local.set $v
            (i32.load
              (i32.add (local.get $ptr)
                (i32.mul (local.get $j) (i32.const 4)))))
          (i32.store
            (i32.add (local.get $ptr)
              (i32.mul (local.get $j) (i32.const 4)))
            (if (result i32)
              (i32.eq (local.get $v) (i32.const 3))
              (then (i32.const 21))
              (else
                (if (result i32)
                  (i32.eq (local.get $v) (i32.const 4))
                  (then (i32.const 22))
                  (else (i32.const 0))))))
          (local.set $j (i32.add (local.get $j) (i32.const 1)))
          (br $loop)))
      (i32.store (i32.const 0) (local.get $ptr))
      (i32.store (i32.const 4) (local.get $n))
      (i32.const 0)))
  (core instance $i (instantiate $m))
  (func (export "classify") (param "rows" (list u32)) (result (list u32))
    (canon lift (core func $i "classify")
      (memory (core memory $i "memory"))
      (realloc (core func $i "alloc")))))
