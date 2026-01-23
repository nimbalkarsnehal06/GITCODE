package com.fpo.app.keycloaksecurity.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Annotation to mark controllers or classes that require JWT token validation.
 * When applied to a class, all endpoints in that class will require valid authentication.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface Securable {

    /**
     * Optional roles required to access the annotated resource.
     * If empty, only token validation is performed.
     */
    String[] roles() default {};

    /**
     * Optional description for documentation purposes.
     */
    String value() default "";
}
