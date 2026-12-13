(component
  (core module $guest
    (memory (export "memory") 1 1)
    ;; A single canonical list allocation, followed by one in-place transform.
    (func (export "alloc") (param i32 i32 i32 i32) (result i32) i32.const 16)
    (func (export "classify") (param $ptr i32) (param $len i32) (result i32)
      (local $end i32) (local $value i32)
      (i32.store (i32.const 0) (local.get $ptr))
      (i32.store (i32.const 4) (local.get $len))
      (local.set $end (i32.add (local.get $ptr) (i32.mul (local.get $len) (i32.const 4))))
      (block $done
        (loop $next
          (br_if $done (i32.ge_u (local.get $ptr) (local.get $end)))
          (local.set $value (i32.load (local.get $ptr)))
          (i32.store (local.get $ptr)
            (select (i32.add (local.get $value) (i32.const 10)) (i32.const 0)
              (i32.lt_u (i32.sub (local.get $value) (i32.const 1)) (i32.const 2))))
          (local.set $ptr (i32.add (local.get $ptr) (i32.const 4)))
          (br $next)))
      i32.const 0))
  (core instance $i (instantiate $guest))
  (func (export "classify") (param "rows" (list u32)) (result (list u32))
    (canon lift (core func $i "classify") (memory (core memory $i "memory")) (realloc (core func $i "alloc")))))
