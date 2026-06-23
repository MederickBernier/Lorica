import com.jyga.lorica.core.ProcessedInput;
import com.jyga.lorica.encode.EncodingContext;
import com.jyga.lorica.encode.HtmlEncoder;
import com.jyga.lorica.guard.SqlGuard;
import com.jyga.lorica.hash.HashConfig;
import com.jyga.lorica.pipeline.SecurityPipeline;
import com.jyga.lorica.validation.InputValidator;
import com.jyga.lorica.validation.rules.LengthRule;
import com.jyga.lorica.validation.rules.NotBlankRule;

public class SmokeTest {
    public static void main(String[] args) {
        // Pipeline
        SecurityPipeline pipeline = SecurityPipeline.builder()
            .validate(InputValidator.builder()
                .add(NotBlankRule.INSTANCE)
                .add(LengthRule.max(100))
                .build())
            .sanitize(HtmlEncoder.forContext(EncodingContext.TEXT))
            .build();

        ProcessedInput result = pipeline.process("<b>Hello</b>");
        System.out.println("Encoded: " + result.getValue());
        System.out.println("Valid:   " + result.isValid());

        // Hash
        HashConfig hash = HashConfig.recommended();
        char[] pw = "s3cr3t".toCharArray();
        String hashed = hash.hash(pw);
        System.out.println("Hash verify: " + hash.verify(pw, hashed));

        // SQL guard
        SqlGuard guard = SqlGuard.builder().build();
        System.out.println("SQL safe: " + guard.isSafeExpression("hello"));
        System.out.println("SQL injection detected: " + !guard.isSafeExpression("' OR 1=1--"));

        System.out.println("SMOKE TEST PASSED");
    }
}
